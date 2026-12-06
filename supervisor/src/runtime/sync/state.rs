//! State sync (opt-in via SUPERVISOR_S3_*): pulls durable files at boot,
//! pushes shortly after the vault starts, on a cadence, and at shutdown —
//! so node identity, vaultwarden signing keys, and user content survive
//! ephemeral redeploys (also keeps distance from Let's Encrypt's
//! 5-certs-per-week limit). The bucket holds secrets: keep it private, one
//! container per bucket/path. Every failure is non-fatal; worst case is a
//! fresh node registration, one client re-login, or one cert re-issuance.
//!
//! The scope is the durable set ([`super::synced`], `tailscaled.state`,
//! `rsa_key*`, `config.json`, `certs/**`, `attachments/**`, `sends/**`)
//! spread over two local volumes with historical bucket names. It is
//! enforced on BOTH directions: pushes upload exactly that set, pulls
//! refuse any key outside it (a bucket anyone can write to must not be able
//! to plant arbitrary files on either volume).
//!
//! Content, not size: the bucket-side manifest ([`super::manifest`])
//! records each synced file's size and SHA-256, so a push uploads a file
//! only when its content actually changed and a pull verifies the hash
//! before the file is published. Objects are content-addressed
//! (`objects/<rel>/<sha256>`) and therefore immutable: a change uploads a
//! new key, so a failed or interrupted manifest write can never replace
//! the copy the previous manifest names (the next run re-uploads and
//! commits again). Entries a bucket inherited from before this layout are
//! still pulled from their old `<rel>` key on a miss. Without a manifest
//! (a pre-manifest bucket) the name listing is used, newest version first;
//! legacy path keys are size-checked only, until the first push writes one.
//! Hashes are cached locally keyed by
//! (size, mtime, ctime) ([`super::cache`]) so a quiet push does not
//! re-hash gigabytes, and a cached hash is only ever used to *skip* —
//! every upload records a hash computed from the bytes on disk.
//!
//! A best-effort boot pass reconciles what the manifest does not name:
//! unreferenced objects (a crash between the PUT and the manifest write)
//! are pulled for files missing locally, and every referenced entry is
//! checked against the bucket listing — a file whose object is gone or
//! changed is written to a local repair list, so the next push re-uploads
//! it instead of trusting the stale manifest. The pass costs one listing
//! per boot.
//!
//! Deletions are explicit and conservative ([`super::tombstone`]): a
//! manifest file absent for 24 hours, below a mass-deletion guard, becomes
//! a tombstone; pulls and reconciliation skip it so it cannot be
//! resurrected, and a bounded GC removes its objects after another day. A
//! file that reappears locally clears its tombstone on the next push.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

use crate::config::{BOOT_RESTORE_BUDGET, SyncConfig};
use crate::s3::{Client, Expect, GetError, Listed, MAX_SYNC_OBJECT_BYTES};
use crate::util::fs::{create_real_dirs, read_capped, write_atomic};
use crate::util::log;

use super::bucket::{build, load_manifest, load_tombstones};
use super::manifest::{MANIFEST_NAME, Manifest};
use super::synced::{DOWNLOAD_MODE, Roots, clear_partials, is_bulk, is_synced_file};
use super::tombstone::{TOMBSTONES_NAME, Tombstones};

/// The local record of files the bucket no longer holds correctly: the
/// next push re-uploads them even though the manifest still matches. It is
/// scoped to the remote identity, so switching buckets cannot inherit a
/// repair list that forces stale local bytes over a newer bucket copy.
pub(super) fn repair_path(root: &Path, cfg: &SyncConfig) -> std::path::PathBuf {
    root.join(cfg.sidecar_name("sync-repair"))
}

/// The repair list is a sidecar, not user input: cap and no-follow it.
const MAX_REPAIR_BYTES: u64 = 16 * 1024 * 1024;

/// Read the repair list; a missing or unreadable sidecar is empty.
pub(super) fn read_repair(root: &Path, cfg: &SyncConfig) -> BTreeSet<String> {
    read_capped(&repair_path(root, cfg).to_string_lossy(), MAX_REPAIR_BYTES)
        .map(|text| text.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

/// Rewrite the repair list; an empty list removes the file. Best-effort:
/// a failed write only means the next boot re-computes it. Atomic, so a
/// symlink at the sidecar path is replaced, never followed.
pub(super) fn write_repair(root: &Path, cfg: &SyncConfig, rels: &BTreeSet<String>) {
    let path = repair_path(root, cfg);
    if rels.is_empty() {
        let _ = std::fs::remove_file(&path);
        return;
    }
    let mut text = String::new();
    for rel in rels {
        // A path cannot be represented in a line-oriented file if it
        // contains a control character; such a name is pathological.
        if rel.chars().any(char::is_control) {
            continue;
        }
        text.push_str(rel);
        text.push('\n');
    }
    if let Err(e) = write_atomic(&path.to_string_lossy(), text.as_bytes(), 0o600) {
        log::err(&format!("state sync: cannot record the repair list ({e})"));
    }
}

/// Local record of paths a restore could not put on disk (or could not
/// prove equal to the bucket). While a path is listed, a push must not
/// replace its manifest entry or tombstone it: the vault may have created
/// a replacement (a fresh signing key, a new node identity) that would
/// otherwise shadow the bucket's last-good copy.
pub(super) fn incomplete_path(root: &Path, cfg: &SyncConfig) -> std::path::PathBuf {
    root.join(cfg.sidecar_name("sync-incomplete"))
}

/// The record is a sidecar, not user input: cap and no-follow it.
const MAX_INCOMPLETE_BYTES: u64 = 4 * 1024 * 1024;

/// Sentinel recorded when the critical pass could not even reach the bucket,
/// so it could not enumerate the paths it failed to restore. While present,
/// every non-deletable push is blocked.
pub(super) const CRITICAL_SENTINEL: &str = ".critical-restore";
/// Sentinel recorded when the bulk pass could not reach the bucket, so no
/// attachment could be proven present. While present, no deletable path is
/// tombstoned.
pub(super) const BULK_SENTINEL: &str = ".bulk-restore";

/// Read the incomplete-restore record; a missing or unreadable sidecar is
/// empty.
pub(super) fn read_incomplete(root: &Path, cfg: &SyncConfig) -> BTreeSet<String> {
    read_capped(
        &incomplete_path(root, cfg).to_string_lossy(),
        MAX_INCOMPLETE_BYTES,
    )
    .map(|text| text.lines().map(str::to_string).collect())
    .unwrap_or_default()
}

/// Rewrite the incomplete-restore record; an empty set removes the file.
/// Best-effort: a failed write leaves the previous record, which is the
/// conservative direction (it only blocks pushes).
pub(super) fn write_incomplete(root: &Path, cfg: &SyncConfig, rels: &BTreeSet<String>) {
    let path = incomplete_path(root, cfg);
    if rels.is_empty() {
        let _ = std::fs::remove_file(&path);
        return;
    }
    let mut text = String::new();
    for rel in rels {
        if rel.chars().any(char::is_control) {
            continue;
        }
        text.push_str(rel);
        text.push('\n');
    }
    if let Err(e) = write_atomic(&path.to_string_lossy(), text.as_bytes(), 0o600) {
        log::err(&format!(
            "state sync: cannot record the incomplete-restore list ({e})"
        ));
    }
}

/// Whether a real file or directory occupies the path. A symlink does not: the
/// pull may replace the link itself, never write through it.
fn local_present(target: &Path) -> bool {
    std::fs::symlink_metadata(target)
        .is_ok_and(|meta| meta.file_type().is_file() || meta.file_type().is_dir())
}

/// Whether a bucket key should be written locally: only when nothing real
/// is there yet, so an existing local file is never overwritten by the
/// bucket.
fn should_pull(target: &Path) -> bool {
    !local_present(target)
}

/// The content-addressed key for one file's content: `objects/<rel>/<sha256>`.
/// A change uploads a new key, so an interrupted push cannot overwrite the copy
/// the previous manifest names.
pub(super) fn object_key(rel: &str, sha256: &str) -> String {
    format!("objects/{rel}/{sha256}")
}

/// Split a content-addressed key into `(rel, sha256)`; `None` for the manifest,
/// a legacy path key, or any malformed name.
pub(super) fn split_object_key<'a>(key: &'a str, prefix: &str) -> Option<(&'a str, &'a str)> {
    let rest = key.strip_prefix(prefix)?;
    let rest = rest.strip_prefix("objects/")?;
    let (rel, sha256) = rest.rsplit_once('/')?;
    let well_formed =
        sha256.len() == 64 && sha256.chars().all(|c| c.is_ascii_hexdigit()) && !rel.is_empty();
    well_formed.then_some((rel, sha256))
}

/// One version of a file found in the listing.
#[derive(Clone)]
struct Version {
    /// Lowercase-hex SHA-256 named by the object key.
    sha256: String,
    /// Listed object size in bytes.
    size: u64,
    /// Provider RFC3339 timestamp, parsed before ordering versions.
    last_modified: String,
}

/// Pick the newest version per file; a file with several versions is recovered
/// only when their timestamps order it unambiguously.
fn choose_newest(versions: impl Iterator<Item = (String, Version)>) -> BTreeMap<String, Version> {
    let mut by_rel: BTreeMap<String, Vec<Version>> = BTreeMap::new();
    for (rel, version) in versions {
        by_rel.entry(rel).or_default().push(version);
    }
    let mut chosen = BTreeMap::new();
    for (rel, mut versions) in by_rel {
        if versions.len() == 1 {
            chosen.insert(rel, versions.remove(0));
            continue;
        }
        let mut parsed: Vec<(jiff::Timestamp, Version)> = Vec::with_capacity(versions.len());
        let mut ordered = true;
        for version in versions {
            match version.last_modified.parse::<jiff::Timestamp>() {
                Ok(stamp) => parsed.push((stamp, version)),
                Err(_) => {
                    ordered = false;
                    break;
                }
            }
        }
        if !ordered {
            continue;
        }
        parsed.sort_by_key(|(stamp, _)| *stamp);
        // Only the maximum has to be unique. An older tie is still
        // ordered below a distinct newest and must not hide it.
        if parsed.len() > 1 && parsed[parsed.len() - 2].0 == parsed[parsed.len() - 1].0 {
            continue;
        }
        let (_, version) = parsed.pop().expect("non-empty");
        chosen.insert(rel, version);
    }
    chosen
}

/// A listing split into the two layouts: the newest unambiguous
/// content-addressed version per path, every legacy path key, and malformed
/// top-level object keys a caller must not silently ignore.
struct ListingVersions {
    objects: BTreeMap<String, Version>,
    legacy: BTreeMap<String, (u64, String)>,
    malformed: Vec<String>,
    /// Content-addressed paths whose newest version cannot be ordered
    /// (a tied maximum or an unparseable stamp). A rebuild must not omit
    /// them just because no single version can be chosen.
    unordered: Vec<String>,
}

/// Classify one listing. `keep` filters synced paths for the caller's scope;
/// metadata and folder markers are always dropped.
fn classify_listing(
    listed: &[Listed],
    cfg: &SyncConfig,
    abort: &impl Fn() -> bool,
    keep: impl Fn(&str) -> bool,
) -> Option<ListingVersions> {
    let mut objects: BTreeMap<String, Vec<Version>> = BTreeMap::new();
    let mut legacy = BTreeMap::new();
    let mut malformed = Vec::new();
    for item in listed {
        if abort() {
            return None;
        }
        let Some(rest) = item.key.strip_prefix(cfg.prefix()) else {
            continue;
        };
        if rest == MANIFEST_NAME || rest == TOMBSTONES_NAME {
            continue;
        }
        if let Some((rel, sha256)) = split_object_key(&item.key, cfg.prefix()) {
            if !keep(rel) {
                continue;
            }
            objects.entry(rel.to_string()).or_default().push(Version {
                sha256: sha256.to_string(),
                size: item.size,
                last_modified: item.last_modified.clone(),
            });
            continue;
        }
        // A console folder marker is not a file; skip it. Any other
        // malformed content-addressed key cannot be attributed to a synced
        // path, so this pass cannot prove what it covers.
        if rest == "objects" || rest.starts_with("objects/") {
            if rest == "objects" || rest.ends_with('/') {
                continue;
            }
            malformed.push(rest.to_string());
            continue;
        }
        if !keep(rest) {
            continue;
        }
        legacy.insert(rest.to_string(), (item.size, item.last_modified.clone()));
    }
    let rels: Vec<String> = objects.keys().cloned().collect();
    let objects = choose_newest(objects.into_iter().flat_map(|(rel, versions)| {
        versions
            .into_iter()
            .map(move |version| (rel.clone(), version))
    }));
    let unordered = rels
        .into_iter()
        .filter(|rel| !objects.contains_key(rel))
        .collect();
    Some(ListingVersions {
        objects,
        legacy,
        malformed,
        unordered,
    })
}

/// Order the legacy key for `rel` against the newest content-addressed
/// version. `None` when either stamp is missing or unparseable, or the path
/// has only one layout.
fn legacy_order(view: &ListingVersions, rel: &str) -> Option<Ordering> {
    let current = view.objects.get(rel)?;
    let (_, stamp) = view.legacy.get(rel)?;
    let legacy = stamp.parse::<jiff::Timestamp>().ok()?;
    let current = current.last_modified.parse::<jiff::Timestamp>().ok()?;
    Some(legacy.cmp(&current))
}

/// Bucket-relative synced files whose bucket content is not provably
/// covered locally, over the whole prefix (both layouts). A content-addressed
/// object is covered only when the local bytes hash to the SHA-256 in its key;
/// a legacy path key is covered when the local regular file has the listed
/// size, because the key carries no hash. Only the newest version of a file
/// matters: the older layout is a fallback. `None` = the listing failed or
/// the pass was aborted, which the caller treats as "cannot prove
/// completeness".
pub(super) fn remote_only_files(
    client: &Client,
    cfg: &SyncConfig,
    roots: &Roots,
    tombstones: &Tombstones,
    abort: &impl Fn() -> bool,
) -> Option<Vec<String>> {
    let listed = client.list(cfg.prefix(), abort).ok()?;
    let view = classify_listing(&listed, cfg, abort, |rel| {
        !tombstones.contains(rel) && is_synced_file(rel, cfg.state_file.as_deref())
    })?;
    let mut missing = view.malformed.clone();
    missing.extend(view.unordered.iter().cloned());
    for rel in view.objects.keys() {
        if abort() {
            return None;
        }
        // A strictly newer legacy key is the current source; its size check
        // below decides, so the older object is only a fallback.
        if legacy_order(&view, rel) == Some(Ordering::Greater) {
            continue;
        }
        match view.objects.get(rel) {
            Some(version)
                if local_object_matches(roots, cfg, rel, version.size, &version.sha256) => {}
            _ => missing.push(rel.clone()),
        }
    }
    for (rel, (size, _)) in &view.legacy {
        if abort() {
            return None;
        }
        // A legacy key older than the newest content-addressed object is a
        // fallback, not the current copy. Requiring its size would stall a
        // migrated bucket after a manifest loss. A newer or unorderable
        // legacy key may still be current, so it keeps the size check.
        if legacy_order(&view, rel) == Some(Ordering::Less) {
            continue;
        }
        if !local_size_matches(roots, cfg, rel, *size) {
            missing.push(rel.clone());
        }
    }
    missing.sort();
    missing.dedup();
    Some(missing)
}

/// The refusal log for a rebuilt manifest whose bucket coverage is unproven:
/// a short, sanitized path list and the operator's recovery options.
pub(super) fn uncovered_message(missing: &[String]) -> String {
    let mut names = String::new();
    for rel in missing.iter().take(5) {
        if !names.is_empty() {
            names.push_str(", ");
        }
        names.push_str(&log::sanitize(rel));
    }
    if missing.len() > 5 {
        names.push_str(", ...");
    }
    format!(
        "state sync: the bucket holds {} file(s) not provably covered by local \
         content ({names}); refusing to push until they are restored (remove a \
         stale local file and reboot so the pull can fill it, or repair the \
         bucket key)",
        missing.len()
    )
}

/// Whether the local copy is a regular file of `size` bytes whose SHA-256 is
/// `sha256`. Opened without following a symlink in any component: a link is
/// not proof that the bucket's bytes are on this volume.
fn local_object_matches(
    roots: &Roots,
    cfg: &SyncConfig,
    rel: &str,
    size: u64,
    sha256: &str,
) -> bool {
    let root = roots.local_root(rel, cfg.state_file.as_deref());
    let Ok(mut file) = crate::util::fs::open_under(&root, rel) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    meta.is_file()
        && meta.len() == size
        && crate::util::hash::sha256_reader(&mut file).is_ok_and(|hash| hash == sha256)
}

/// Whether a legacy path key is covered locally. Without a hash in the key,
/// the listed size is the only evidence available.
fn local_size_matches(roots: &Roots, cfg: &SyncConfig, rel: &str, size: u64) -> bool {
    let root = roots.local_root(rel, cfg.state_file.as_deref());
    let Ok(file) = crate::util::fs::open_under(&root, rel) else {
        return false;
    };
    file.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.len() == size)
}

/// Recover objects the manifest does not name and note referenced objects the
/// bucket no longer holds, from one best-effort listing. Returns how many files
/// were recovered; a failed listing only costs this pass.
fn reconcile_objects(
    roots: &Roots,
    client: &Client,
    cfg: &SyncConfig,
    scope: RestoreScope,
    manifest: Option<&Manifest>,
    tombstones: &Tombstones,
    abort: &impl Fn() -> bool,
) -> usize {
    let listed = match client.list(cfg.prefix(), abort) {
        Ok(listed) => listed,
        Err(e) => {
            log::info(&format!("state sync: reconciliation skipped ({e})"));
            return 0;
        }
    };
    let mut present: BTreeMap<&str, u64> = BTreeMap::new();
    let mut candidates = Vec::new();
    for item in &listed {
        present.insert(item.key.as_str(), item.size);
        let Some((rel, sha256)) = split_object_key(&item.key, cfg.prefix()) else {
            continue;
        };
        if tombstones.contains(rel)
            || !is_synced_file(rel, cfg.state_file.as_deref())
            || !scope.includes(rel)
        {
            continue;
        }
        if manifest.is_some_and(|manifest| manifest.get(rel).is_some()) {
            continue;
        }
        candidates.push((
            rel.to_string(),
            Version {
                sha256: sha256.to_string(),
                size: item.size,
                last_modified: item.last_modified.clone(),
            },
        ));
    }

    let mut recovered = 0usize;
    for (rel, version) in choose_newest(candidates.into_iter()) {
        if abort() {
            break;
        }
        let local = roots.local(&rel, cfg.state_file.as_deref());
        if local_present(&local) {
            continue;
        }
        let rel_parent = Path::new(&rel).parent().unwrap_or_else(|| Path::new(""));
        let root = roots.local_root(&rel, cfg.state_file.as_deref());
        if create_real_dirs(&root, rel_parent).is_err() {
            continue;
        }
        let key = format!("{}{}", cfg.prefix(), object_key(&rel, &version.sha256));
        let expect = Expect {
            size: Some(version.size),
            sha256: Some(&version.sha256),
            max_bytes: MAX_SYNC_OBJECT_BYTES,
            mode: DOWNLOAD_MODE,
        };
        match client.get_under(&key, &root, &rel, expect, abort) {
            Ok(()) => {
                recovered += 1;
                log::info(&format!(
                    "state sync: recovered unreferenced {}",
                    log::sanitize(&rel)
                ));
            }
            Err(e) => log::err(&format!(
                "state sync: recovery of {} failed ({e})",
                log::sanitize(&rel)
            )),
        }
    }

    // Verify every referenced object against the listing (presence and
    // size; content is only checked when a pull downloads it).
    let mut repair = read_repair(&roots.state, cfg);
    if let Some(manifest) = manifest {
        for (rel, entry) in manifest.iter() {
            if abort() {
                break;
            }
            if tombstones.contains(rel) || !scope.includes(rel) {
                continue;
            }
            let object = format!("{}{}", cfg.prefix(), object_key(rel, &entry.sha256));
            let legacy = format!("{}{}", cfg.prefix(), rel);
            let held = present
                .get(object.as_str())
                .is_some_and(|size| *size == entry.size)
                || present
                    .get(legacy.as_str())
                    .is_some_and(|size| *size == entry.size);
            if held {
                // A repair entry may record a hash failure the listing
                // cannot see (same size); only a successful re-upload
                // clears it.
                continue;
            }
            if local_present(&roots.local(rel, cfg.state_file.as_deref())) {
                log::err(&format!(
                    "state sync: the bucket no longer holds the current copy of {}; \
                     re-uploading it on the next push",
                    log::sanitize(rel)
                ));
                repair.insert(rel.clone());
            } else {
                log::err(&format!(
                    "state sync: the bucket no longer holds {} and no local copy exists",
                    log::sanitize(rel)
                ));
            }
        }
    }
    write_repair(&roots.state, cfg, &repair);
    recovered
}

/// One pull candidate: its relative path, plus the manifest's expectations
/// when it came from the manifest.
struct Target {
    /// Bucket-relative path to write.
    rel: String,
    /// Expected size, from the manifest or the listing.
    size: Option<u64>,
    /// Expected hash, present only when the manifest named it.
    sha256: Option<String>,
}

/// Which half of the durable set a restore pass owns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RestoreScope {
    /// Everything (tests and explicit reconciliation).
    #[cfg(test)]
    All,
    /// Identity, signing keys, config, and certs: the boot pass, before
    /// tailscaled starts.
    Critical,
    /// Attachments and Sends: the after-start task, so user content never
    /// delays the gate.
    Bulk,
}

impl RestoreScope {
    /// Whether this pass owns `rel`.
    fn includes(self, rel: &str) -> bool {
        match self {
            #[cfg(test)]
            Self::All => true,
            Self::Critical => !is_bulk(rel),
            Self::Bulk => is_bulk(rel),
        }
    }

    /// The name used in log lines.
    fn label(self) -> &'static str {
        match self {
            #[cfg(test)]
            Self::All => "state",
            Self::Critical => "critical state",
            Self::Bulk => "user content",
        }
    }

    /// The sentinel recorded when this pass cannot even reach the bucket.
    fn sentinel(self) -> Option<&'static str> {
        match self {
            Self::Critical => Some(CRITICAL_SENTINEL),
            Self::Bulk => Some(BULK_SENTINEL),
            #[cfg(test)]
            Self::All => None,
        }
    }
}

/// Pull boot-critical files (identity, `rsa_key*`, `config.json`, certs) from
/// the bucket before tailscaled starts. Fill-only, and every manifest entry is
/// hash-verified before it is published; only keys inside the synced set are
/// written. Attachments and Sends are left for [`restore_bulk`].
pub fn restore_state(cfg: &SyncConfig, abort: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + BOOT_RESTORE_BUDGET;
    restore_scoped_at(&Roots::production(), cfg, RestoreScope::Critical, || {
        abort() || Instant::now() >= deadline
    })
}

/// Pull user content (attachments and Sends) after the vault starts. Bounded
/// by the same budget as one push; a stop request aborts it.
pub fn restore_bulk(cfg: &SyncConfig, abort: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + crate::config::BULK_RESTORE_BUDGET;
    restore_scoped_at(&Roots::production(), cfg, RestoreScope::Bulk, || {
        abort() || Instant::now() >= deadline
    })
}

/// [`restore_state`]/[`restore_bulk`] with explicit roots (tests use a
/// scratch directory).
#[cfg(test)]
pub(super) fn restore_state_at(roots: &Roots, cfg: &SyncConfig, abort: impl Fn() -> bool) -> bool {
    restore_scoped_at(roots, cfg, RestoreScope::All, abort)
}

/// The boot-critical half, with explicit roots.
#[cfg(test)]
pub(super) fn restore_critical_at(
    roots: &Roots,
    cfg: &SyncConfig,
    abort: impl Fn() -> bool,
) -> bool {
    restore_scoped_at(roots, cfg, RestoreScope::Critical, abort)
}

/// The user-content half, with explicit roots.
#[cfg(test)]
pub(super) fn restore_bulk_at(roots: &Roots, cfg: &SyncConfig, abort: impl Fn() -> bool) -> bool {
    restore_scoped_at(roots, cfg, RestoreScope::Bulk, abort)
}

fn restore_scoped_at(
    roots: &Roots,
    cfg: &SyncConfig,
    scope: RestoreScope,
    abort: impl Fn() -> bool,
) -> bool {
    // The record survives across passes: the boot pass keeps what a previous
    // bulk failure left, and vice versa.
    let mut incomplete = read_incomplete(&roots.state, cfg);
    let unreachable = |incomplete: &mut BTreeSet<String>| {
        if let Some(sentinel) = scope.sentinel() {
            incomplete.insert(sentinel.to_string());
        }
        write_incomplete(&roots.state, cfg, incomplete);
    };
    let Some(client) = build(cfg) else {
        unreachable(&mut incomplete);
        return false;
    };
    // A partial left by a dead transfer must not be resumed against
    // different content; every boot starts clean.
    let cleared = clear_partials(roots, cfg.state_file.as_deref());
    if cleared > 0 {
        log::info(&format!(
            "state sync: removed {cleared} stale partial download(s)"
        ));
    }
    // The manifest is the bucket's record (hashes included). Without one
    // (legacy layout) the listing is authoritative; an unreadable one falls
    // back to the listing loudly, with the size check still applying.
    let manifest = match load_manifest(&client, cfg, &abort) {
        Ok(manifest) => manifest,
        Err(e) => {
            log::err(&format!(
                "state sync: cannot read the manifest ({e}); falling back to the \
                 name listing"
            ));
            None
        }
    };
    // Deletions are authoritative. An unreadable tombstone list could
    // resurrect a deleted path from a legacy key, so the pull fails closed
    // instead of guessing.
    let tombstones = match load_tombstones(&client, cfg, &abort) {
        Ok(Some(tombstones)) => tombstones,
        Ok(None) => Tombstones::default(),
        Err(e) => {
            log::err(&format!(
                "state sync: cannot read the tombstone list ({e}); refusing \
                 the state pull this run"
            ));
            unreachable(&mut incomplete);
            return false;
        }
    };
    let targets: Vec<Target> = match &manifest {
        Some(manifest) => manifest
            .iter()
            .filter(|(rel, _)| scope.includes(rel))
            .map(|(rel, entry)| Target {
                rel: rel.clone(),
                size: Some(entry.size),
                sha256: Some(entry.sha256.clone()),
            })
            .collect(),
        None => {
            let listed = match client.list(cfg.prefix(), &abort) {
                Ok(l) => l,
                Err(e) => {
                    log::err(&format!("state sync: pull failed ({e}); continuing"));
                    unreachable(&mut incomplete);
                    return false;
                }
            };
            // A bare listing can still order versions by timestamp. Restore
            // the newest source of each path, whichever layout holds it.
            let Some(view) = classify_listing(&listed, cfg, &abort, |rel| {
                !tombstones.contains(rel)
                    && is_synced_file(rel, cfg.state_file.as_deref())
                    && scope.includes(rel)
            }) else {
                unreachable(&mut incomplete);
                return false;
            };
            let mut targets = Vec::new();
            for (rel, version) in &view.objects {
                if legacy_order(&view, rel) == Some(Ordering::Greater) {
                    continue; // the newer legacy key is the target below
                }
                targets.push(Target {
                    rel: rel.clone(),
                    size: Some(version.size),
                    sha256: Some(version.sha256.clone()),
                });
            }
            for (rel, (size, _)) in &view.legacy {
                if view.objects.contains_key(rel)
                    && legacy_order(&view, rel) != Some(Ordering::Greater)
                {
                    continue; // the object is current; its target is above
                }
                targets.push(Target {
                    rel: rel.clone(),
                    size: Some(*size),
                    sha256: None,
                });
            }
            targets
        }
    };
    let mut ok = true;
    let mut pulled = 0usize;
    let mut kept = 0usize;
    let mut deleted = 0usize;
    let mut invalid_pulls: BTreeSet<String> = BTreeSet::new();
    let sentinel_incomplete = match scope {
        RestoreScope::Critical => incomplete.contains(CRITICAL_SENTINEL),
        RestoreScope::Bulk => incomplete.contains(BULK_SENTINEL),
        #[cfg(test)]
        RestoreScope::All => false,
    };
    for target in targets {
        let was_incomplete = incomplete.contains(&target.rel) || sentinel_incomplete;
        if tombstones.contains(&target.rel) {
            incomplete.remove(&target.rel);
            deleted += 1;
            continue;
        }
        if abort() {
            // The pull is incomplete; false is the honest result, and the
            // record must survive for the push guard. Add the scope sentinel
            // because the unprocessed targets are still unknown: a timed-out
            // bulk pass must not let the next push tombstone them.
            if let Some(sentinel) = scope.sentinel() {
                incomplete.insert(sentinel.to_string());
            }
            write_incomplete(&roots.state, cfg, &incomplete);
            return false;
        }
        if !is_synced_file(&target.rel, cfg.state_file.as_deref()) {
            log::err(&format!(
                "state sync: pull ignored {} (outside the synced set)",
                log::sanitize(&target.rel)
            ));
            ok = false;
            continue;
        }
        let local_path = roots.local(&target.rel, cfg.state_file.as_deref());
        let local = local_path.to_string_lossy().into_owned();
        if !should_pull(Path::new(&local)) {
            // Fill-only: the local copy wins. If the path (or its whole
            // scope) was recorded incomplete, clear the block only when the
            // local bytes match the bucket's hash; a locally generated
            // replacement key must keep blocking pushes.
            if was_incomplete {
                if local_matches(&local, &target) {
                    incomplete.remove(&target.rel);
                } else {
                    incomplete.insert(target.rel.clone());
                }
            }
            kept += 1;
            continue;
        }
        // Reject a symlinked parent component: a bucket-controlled path must
        // never redirect a supervisor write outside its volume. The
        // download itself opens the parent with openat/O_NOFOLLOW, so a
        // swap after this check cannot redirect the temp or the rename.
        let rel_parent = Path::new(&target.rel)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        let root = roots.local_root(&target.rel, cfg.state_file.as_deref());
        if let Err(e) = create_real_dirs(&root, rel_parent) {
            log::err(&format!(
                "state sync: cannot create the parent of {}: {e}",
                log::sanitize(&target.rel)
            ));
            incomplete.insert(target.rel.clone());
            ok = false;
            continue;
        }
        let expect = Expect {
            size: target.size,
            sha256: target.sha256.as_deref(),
            max_bytes: MAX_SYNC_OBJECT_BYTES,
            mode: DOWNLOAD_MODE,
        };
        // Manifest entries name content-addressed objects; an entry a
        // bucket inherited from before the layout still lives at the old
        // `<rel>` key, so a miss falls back to it. Listing-only targets
        // (no manifest) use the legacy key directly. Whichever key answers
        // must still pass the manifest's hash check.
        let legacy = format!("{}{}", cfg.prefix(), target.rel);
        let primary = match target.sha256.as_deref() {
            Some(sha256) => format!("{}{}", cfg.prefix(), object_key(&target.rel, sha256)),
            None => legacy.clone(),
        };
        let mut invalid = false;
        let result: Result<(), GetError> =
            match client.get_under(&primary, &root, &target.rel, expect, &abort) {
                Ok(()) => Ok(()),
                Err(primary_err) => {
                    if matches!(primary_err, GetError::Invalid(_)) {
                        invalid = true;
                    }
                    if target.sha256.is_some() && primary != legacy {
                        // Legacy fallback for entries a bucket inherited from
                        // before the layout change.
                        match client.get_under(&legacy, &root, &target.rel, expect, &abort) {
                            Ok(()) => Ok(()),
                            Err(legacy_err) => {
                                if matches!(legacy_err, GetError::Invalid(_)) {
                                    invalid = true;
                                }
                                Err(GetError::Transport(format!(
                                    "content-addressed key failed ({primary_err}); the legacy \
                                     key failed too ({legacy_err})"
                                )))
                            }
                        }
                    } else {
                        Err(primary_err)
                    }
                }
            };
        match result {
            Ok(()) => {
                incomplete.remove(&target.rel);
                pulled += 1;
                log::info(&format!("state sync: pulled {}", target.rel));
            }
            Err(e) => {
                // A hash/size failure means the bucket copy is not the one
                // the manifest describes. Mark it for a forced re-upload;
                // a presence/size-only reconciliation must not clear that.
                // It also stays blocking: the local file (if any) must not
                // replace the bucket entry until a pull succeeds.
                incomplete.insert(target.rel.clone());
                if invalid {
                    invalid_pulls.insert(target.rel.clone());
                }
                log::err(&format!("state sync: pull failed ({e}); continuing"));
                ok = false;
            }
        }
    }
    if !invalid_pulls.is_empty() {
        let mut repair = read_repair(&roots.state, cfg);
        repair.extend(invalid_pulls);
        write_repair(&roots.state, cfg, &repair);
    }
    // Recover objects the manifest does not name (a crash between the PUT
    // and the manifest write, or an unreadable manifest), and note any
    // referenced object the bucket no longer holds.
    pulled += reconcile_objects(
        roots,
        &client,
        cfg,
        scope,
        manifest.as_ref(),
        &tombstones,
        &abort,
    );
    if ok && let Some(sentinel) = scope.sentinel() {
        // The pass completed: the "could not reach the bucket" block is
        // gone; any specific path failures remain recorded above.
        incomplete.remove(sentinel);
    }
    write_incomplete(&roots.state, cfg, &incomplete);
    if deleted > 0 {
        log::info(&format!(
            "state sync: skipped {deleted} intentionally deleted path(s)"
        ));
    }
    if ok && pulled + kept + deleted > 0 {
        log::info(&format!(
            "state sync: {} pull ok ({}, {pulled} new, {kept} kept, {deleted} deleted)",
            scope.label(),
            cfg.remote
        ));
    }
    ok
}

/// Whether a local file's content matches the manifest target's hash. A
/// listing-only target has no hash and cannot prove a match.
fn local_matches(local: &str, target: &Target) -> bool {
    match target.sha256.as_deref() {
        Some(sha256) => crate::util::hash::sha256_file(local).is_ok_and(|hash| hash == sha256),
        None => false,
    }
}

#[cfg(test)]
mod tests;
