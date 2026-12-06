//! Backup lineage continuity: the stale-DB shadow guard. "Newest wins"
//! restore is only sound if every push comes from the lineage that owns the
//! bucket's newest generation. A sidecar on the supervisor-only /state
//! volume records that ownership as the manifest generation this volume
//! last pushed or imported; pushes from a DB that cannot prove continuity
//! are refused
//! instead of silently shadowing good backups. An explicit adoption
//! (`SUPERVISOR_DB_BACKUP_ADOPT=true`, separate from `RESTORE`) overwrites a
//! stale or missing sidecar: the remedy must work, or a crash between the
//! manifest write and the sidecar write would jam backups forever.

use std::path::Path;

use crate::util::fs::{read_capped, write_atomic};
use crate::util::log;

/// On the supervisor-only state volume (not the vault-writable data
/// volume): the sidecar records the newest manifest generation this
/// lineage has produced (after a push) or adopted (after a restore). Keyed
/// by the database and remote, so changing either starts a new identity.
pub(super) fn sidecar_path(state_dir: &str, key: &str) -> String {
    Path::new(state_dir)
        .join(format!("db-backups-{key}.state"))
        .to_string_lossy()
        .into_owned()
}

/// The pre-keying sidecar (one database, one remote); read once so an
/// existing deployment keeps its lineage, then superseded by the keyed
/// file on the next write.
fn legacy_path(state_dir: &str) -> String {
    Path::new(state_dir)
        .join("db-backups.state")
        .to_string_lossy()
        .into_owned()
}

/// What the sidecar records.
pub(super) enum Known {
    /// Current format: the generation of the newest dump this lineage owns.
    Generation(u64),
    /// Pre-manifest format: a bare object name, resolved against the
    /// manifest or listing by the caller. Rewritten as a generation once
    /// a push persists a manifest.
    LegacyName(String),
}

/// The recorded lineage, if any.
///
/// Only a missing keyed file falls back to the legacy record; a symlink,
/// directory, or unreadable file at the keyed name yields `None`.
#[cfg(test)]
pub(super) fn read(state_dir: &str, key: &str) -> Option<Known> {
    read_with_legacy(state_dir, key, None)
}

/// [`read`] with one extra fallback: the key this identity used before the
/// remote label was excluded. A missing new-keyed file is checked against
/// that old-keyed file once, so upgrading does not orphan a deployment's
/// lineage; the next write uses the new key. As with every fallback, only a
/// *missing* file qualifies — anything else at the name is unusable, never
/// silently skipped to an older record.
pub(super) fn read_with_legacy(
    state_dir: &str,
    key: &str,
    legacy_key: Option<&str>,
) -> Option<Known> {
    // The sidecar is a generation or a legacy object name; 1 KiB is ample.
    // A symlink, directory, or oversized/corrupt file is "no usable
    // lineage". Only a missing keyed file falls back to the older records:
    // anything else at the keyed name must not silently adopt stale
    // lineage.
    let keyed = sidecar_path(state_dir, key);
    let path = match std::fs::symlink_metadata(&keyed) {
        Ok(meta) if meta.file_type().is_file() => keyed,
        Ok(_) => return None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(legacy_key) = legacy_key {
                let old = sidecar_path(state_dir, legacy_key);
                match std::fs::symlink_metadata(&old) {
                    Ok(meta) if meta.file_type().is_file() => old,
                    Ok(_) => return None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => legacy_path(state_dir),
                    Err(_) => return None,
                }
            } else {
                legacy_path(state_dir)
            }
        }
        Err(_) => return None,
    };
    let text = read_capped(&path, 1024).ok()?;
    let value = text.trim();
    if value.is_empty() {
        return None;
    }
    match value.parse::<u64>() {
        Ok(generation) => Some(Known::Generation(generation)),
        Err(_) => Some(Known::LegacyName(value.to_string())),
    }
}

/// Record the newest generation for this lineage. Best-effort: a failed
/// write is logged loudly — the next push refuses (missing continuity)
/// rather than guess, and ADOPT=true can re-establish it.
pub(super) fn write(state_dir: &str, key: &str, generation: u64) {
    write_text(state_dir, key, &format!("{generation}\n"));
}

/// Record a legacy object name (pre-manifest bucket): resolved against
/// the listing on the next tick.
pub(super) fn write_name(state_dir: &str, key: &str, name: &str) {
    write_text(state_dir, key, &format!("{name}\n"));
}

/// Atomically replace the sidecar; a failure is logged, never returned.
fn write_text(state_dir: &str, key: &str, text: &str) {
    let path = sidecar_path(state_dir, key);
    // Atomic replace: a symlink at the sidecar path is replaced, never
    // followed, and the 0600 mode is exact.
    if let Err(e) = write_atomic(&path, text.as_bytes(), 0o600) {
        log::err(&format!(
            "db backup: cannot record lineage state {}: {e}",
            log::sanitize(&path)
        ));
    }
}

/// Whether this database may push its next dump into the bucket.
pub(super) enum Verdict {
    /// The push may go ahead (and will extend this lineage's ownership).
    Proceed,
    /// The bucket holds a newer backup than this lineage can prove;
    /// pushing would shadow it. Remediation is logged by the caller.
    Refuse,
}

/// Compare the lineage's known generation against the bucket's latest
/// (`0` = empty bucket). `known == None` with a non-empty bucket is a
/// foreign or unproven database (refuse — the upgrade path and any
/// swapped-in /data land here, loudly); an empty bucket is a fresh
/// generation (proceed).
pub(super) fn verdict(known: Option<u64>, bucket_latest: u64) -> Verdict {
    if bucket_latest == 0 {
        return Verdict::Proceed;
    }
    match known {
        Some(known) if known >= bucket_latest => Verdict::Proceed,
        _ => Verdict::Refuse,
    }
}

/// Verdict matrix and sidecar round trips, including the legacy fallback.
#[cfg(test)]
mod tests {
    use super::*;

    /// Create a fresh scratch directory for one test.
    fn scratch(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("vw-sup-lin-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.to_string_lossy().into_owned()
    }

    #[test]
    fn verdict_matrix() {
        // empty bucket: any database may start a generation
        assert!(matches!(verdict(None, 0), Verdict::Proceed));
        assert!(matches!(verdict(Some(7), 0), Verdict::Proceed));
        // unproven database against a non-empty bucket: refuse
        assert!(matches!(verdict(None, 3), Verdict::Refuse));
        // behind the bucket: refuse
        assert!(matches!(verdict(Some(2), 3), Verdict::Refuse));
        // at or ahead of the bucket: proceed
        assert!(matches!(verdict(Some(3), 3), Verdict::Proceed));
        assert!(matches!(verdict(Some(4), 3), Verdict::Proceed));
    }

    #[test]
    fn sidecar_round_trips_generations_and_legacy_names() {
        let dir = scratch("roundtrip");
        assert!(read(&dir, "aabb").is_none(), "no sidecar yet");
        write(&dir, "aabb", 12);
        assert!(matches!(read(&dir, "aabb"), Some(Known::Generation(12))));
        write(&dir, "aabb", 13);
        assert!(matches!(read(&dir, "aabb"), Some(Known::Generation(13))));

        // A pre-manifest sidecar (a bare object name) still parses; the
        // caller resolves it against the manifest.
        write_name(&dir, "aabb", "sqlite-20260901T000000Z-aabbccdd.sqlite3");
        match read(&dir, "aabb") {
            Some(Known::LegacyName(name)) => {
                assert_eq!(name, "sqlite-20260901T000000Z-aabbccdd.sqlite3");
            }
            _ => panic!("expected a legacy name"),
        }
        // A different identity starts clean rather than inheriting it.
        assert!(read(&dir, "ccdd").is_none(), "sidecars are per identity");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The pre-keying sidecar is read once, so an upgraded deployment keeps
    /// its lineage; the next write uses the keyed name.
    #[test]
    fn the_legacy_sidecar_is_adopted_once() {
        let dir = scratch("legacy");
        std::fs::write(legacy_path(&dir), b"9\n").unwrap();
        assert!(matches!(read(&dir, "aabb"), Some(Known::Generation(9))));
        write(&dir, "aabb", 10);
        assert!(matches!(read(&dir, "aabb"), Some(Known::Generation(10))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The sidecar key changed to ignore the remote label. An existing
    /// deployment's record must still be found once under the old key,
    /// then the next write uses the new key and the old file stops
    /// mattering.
    #[test]
    fn the_old_sidecar_key_is_adopted_once() {
        let dir = scratch("oldkey");
        write(&dir, "oldkey", 9);
        assert!(matches!(
            read_with_legacy(&dir, "newkey", Some("oldkey")),
            Some(Known::Generation(9))
        ));
        // A new-keyed record always wins over the old key.
        write(&dir, "newkey", 11);
        assert!(matches!(
            read_with_legacy(&dir, "newkey", Some("oldkey")),
            Some(Known::Generation(11))
        ));
        // Without the fallback the old name is not consulted.
        assert!(read(&dir, "otherkey").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A symlink at the keyed sidecar is not a usable record, and it must
    /// not silently fall back to an older legacy sidecar.
    #[test]
    fn a_symlinked_keyed_sidecar_never_falls_back_to_legacy() {
        let dir = scratch("symlink");
        std::fs::write(legacy_path(&dir), b"9\n").unwrap();
        let target = Path::new(&dir).join("target.state");
        std::fs::write(&target, b"12\n").unwrap();
        let link = sidecar_path(&dir, "aabb");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read(&dir, "aabb").is_none());

        std::fs::remove_file(&link).unwrap();
        std::fs::write(&link, b"12\n").unwrap();
        assert!(matches!(read(&dir, "aabb"), Some(Known::Generation(12))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_failure_is_loud_but_nonfatal() {
        // parent dir does not exist: write logs, read stays None
        let dir = "/nonexistent-vw-sup-lin";
        write(dir, "aabb", 1);
        write_name(dir, "aabb", "sqlite-20260901T000000Z-aabbccdd.sqlite3");
        assert!(read(dir, "aabb").is_none());
    }
}
