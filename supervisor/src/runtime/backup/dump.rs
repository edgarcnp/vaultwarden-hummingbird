//! The periodic backup cycle (sweep -> dump -> push -> manifest -> prune).
//! Every phase is bounded and non-fatal; ordering and guards live on
//! [`tick`].

use crate::config::DbBackupConfig;
use crate::s3::{Client, MAX_DB_OBJECT_BYTES};
use crate::util::log;
use crate::util::make_private;

use super::lineage::{self, Known, Verdict};
use super::manifest::{Entry, Manifest};
use super::prune::{gc_orphans, prune};
use super::staging::sweep_staging;
use super::timestamp::timestamp;
use super::tools::{client, list_objects, load_manifest, store_manifest};
use super::unchanged;

/// One periodic backup cycle: sweep staging, dump, push, publish the
/// manifest, prune, sweep old crash orphans. Runs on the maintenance
/// reactor thread; never fatal, aborting early on a stop request.
///
/// Ordering: the dump object is PUT before the manifest that names it, so
/// a crash leaves at most an unreferenced object — never a manifest
/// pointing at a missing one; evicted objects are deleted only after the
/// manifest that dropped them is published, and an unreferenced object
/// older than a day is removed by the orphan sweep.
///
/// Guards run before anything is staged: an empty database has nothing to
/// lose (and backing one up would let a wiped /data poison the bucket),
/// and a database that cannot prove it owns the bucket's newest
/// generation is refused (a stale or foreign DB must not shadow good
/// backups). An absent manifest means the legacy layout: the name listing
/// is converted into an equivalent in-memory manifest, and the first
/// successful push persists it. A dump byte-identical to the newest
/// backup is not re-uploaded (`unchanged`), so a quiet vault mints no
/// redundant objects.
pub fn tick(cfg: &DbBackupConfig, abort: impl Fn() -> bool + Sync) -> bool {
    let ok = tick_inner(cfg, &abort);
    // A stop request is a clean no-op, not a persistence failure; the
    // reactor's status must not escalate a shutdown.
    if abort() { true } else { ok }
}

fn tick_inner(cfg: &DbBackupConfig, abort: impl Fn() -> bool + Sync) -> bool {
    if abort() {
        return false;
    }
    match super::check::is_empty(cfg) {
        Ok(true) => {
            log::info("db backup: database is empty; nothing to back up");
            return true;
        }
        Err(e) => {
            log::err(&format!(
                "db backup: skipped: cannot verify the database is non-empty ({e}); \
                 refusing to back up on a guess — the next tick retries"
            ));
            return false;
        }
        Ok(false) => {}
    }
    let s3 = match client(cfg) {
        Ok(s3) => s3,
        Err(e) => {
            log::err(&format!(
                "db backup: skipped: unusable S3 configuration ({e}); \
                 check the SUPERVISOR_S3_* settings and endpoint"
            ));
            return false;
        }
    };
    let (mut manifest, manifest_loaded) = match load_manifest(&s3, cfg, &abort) {
        Ok(Some(manifest)) => (manifest, true),
        Ok(None) => match list_objects(&s3, cfg, &abort) {
            Ok(listed) => (Manifest::from_listing(&listed), false),
            Err(e) => {
                log::err(&format!(
                    "db backup: skipped: cannot list the bucket ({e}); refusing to back up \
                     without knowing the bucket's newest backup — check credentials and \
                     network; the next tick retries"
                ));
                return false;
            }
        },
        Err(e) => {
            log::err(&format!(
                "db backup: skipped: cannot read the manifest ({e}); refusing to push \
                 without knowing the bucket's history — check credentials and that the \
                 manifest object is readable; the next tick retries"
            ));
            return false;
        }
    };
    // The local lineage: current sidecars hold a generation; a pre-manifest
    // sidecar holds an object name, resolved against the manifest now.
    let sidecar = cfg.sidecar_key();
    let known = resolve_known(
        lineage::read_with_legacy(&cfg.state_dir, &sidecar, Some(&cfg.legacy_sidecar_key())),
        &manifest,
    );
    if matches!(lineage::verdict(known, manifest.latest()), Verdict::Refuse) {
        log::err(&format!(
            "db backup: the bucket holds a newer backup than this database's lineage; \
             refusing to shadow it — boot once with SUPERVISOR_DB_BACKUP_ADOPT=true \
             to adopt generation {}, or clear the bucket to start a new generation",
            manifest.latest(),
        ));
        return false;
    }
    let ts = timestamp();
    let staged = format!("{}/{}-{ts}.{}", cfg.staging, cfg.db_label(), cfg.db_ext());
    let name = object_name(cfg, &ts);

    // Allocate before anything is staged: a saturated generation space
    // must refuse the push, never wrap the manifest back to generation 0.
    let Some(generation) = manifest.next_generation() else {
        log::err(
            "db backup: generation space is exhausted; refusing to push — clear the \
             bucket to start a new generation",
        );
        return false;
    };

    if !sweep_staging(&cfg.staging) {
        return false;
    }
    if !super::sqlite::dump(&cfg.db_path, &staged, &abort) {
        log::err(
            "db backup: dump failed; nothing was uploaded or deleted, the next tick \
             retries (if it repeats, check free space on /state)",
        );
        return false;
    }
    // Owner-only before the staged dump leaves the volume: a dump that
    // could not be restricted must not be pushed (or retained).
    if let Err(e) = make_private(&staged) {
        log::err(&format!(
            "db backup: cannot restrict the staged dump ({e}); nothing was uploaded, \
             the next tick retries"
        ));
        let _ = std::fs::remove_file(&staged);
        return false;
    }
    let size = match std::fs::symlink_metadata(&staged) {
        Ok(meta) => meta.len(),
        Err(e) => {
            log::err(&format!(
                "db backup: cannot size the staged dump ({e}); nothing was uploaded, \
                 the next tick retries"
            ));
            let _ = std::fs::remove_file(&staged);
            return false;
        }
    };
    // The restore path refuses a dump above this cap; uploading one would
    // create a manifest entry that can never be restored.
    if size > MAX_DB_OBJECT_BYTES {
        log::err(&format!(
            "db backup: dump is {size} bytes, over the {MAX_DB_OBJECT_BYTES}-byte \
             restore cap; not uploaded"
        ));
        let _ = std::fs::remove_file(&staged);
        return false;
    }
    // Skip a redundant upload only while this lineage still owns the
    // newest generation, the bytes are unchanged, and the manifest's
    // newest object is still present at the listed size. A missing object
    // (external deletion or a lifecycle rule) forces a fresh push, so the
    // bucket cannot silently lose its newest restorable backup.
    let Some(fingerprint) = unchanged::fingerprint(&staged) else {
        log::err(
            "db backup: cannot hash the staged dump; nothing was uploaded, the next \
             tick retries",
        );
        let _ = std::fs::remove_file(&staged);
        return false;
    };
    let repeat = unchanged::is_repeat(&cfg.state_dir, &sidecar, &fingerprint);
    if upload_is_redundant(known, manifest.latest(), repeat)
        && newest_backup_present(&s3, cfg, &manifest, &abort)
    {
        let _ = std::fs::remove_file(&staged);
        log::info("db backup: dump is identical to the newest backup; upload skipped");
        return false;
    }
    let key = format!("{}{name}", cfg.prefix());
    if let Err(e) = s3.put(&key, &staged, &abort) {
        log::err(&format!(
            "db backup: push failed ({e}); previous backups are intact, the next tick \
             retries (if it repeats, check the bucket credentials and network)"
        ));
        let _ = std::fs::remove_file(&staged);
        return false;
    }
    manifest.push(Entry {
        generation,
        name: name.clone(),
        size,
        sha256: Some(fingerprint.clone()),
    });
    let evicted = manifest.retain(cfg.keep);
    match store_manifest(&s3, cfg, &manifest, &abort) {
        Ok(()) => {
            lineage::write(&cfg.state_dir, &sidecar, generation);
            unchanged::retain(&staged, &cfg.state_dir, &sidecar, &fingerprint);
            log::info(&format!(
                "db backup: pushed {key} ({size} bytes, generation {generation})"
            ));
            prune(&s3, cfg, &evicted, &abort);
            if manifest_loaded {
                gc_orphans(&s3, cfg, &manifest, &evicted, &abort);
            }
        }
        Err(e) => {
            // The dump we just pushed is now unreferenced: remove it so a
            // manifest-write outage cannot accumulate orphans, and leave
            // the lineage where it was so the next tick retries.
            log::err(&format!(
                "db backup: pushed {key} but cannot publish the manifest ({e}); removing \
                 the unreferenced dump and retrying next tick — check that the access \
                 key may write the manifest object"
            ));
            let _ = std::fs::remove_file(&staged);
            if let Err(d) = s3.delete(&key, &abort) {
                log::err(&format!(
                    "db backup: cannot remove the unreferenced dump {key} ({d}); restore \
                     and prune ignore it"
                ));
            }
            return false;
        }
    }
    true
}

/// The dump's bare object name (`sqlite-<timestamp>.sqlite3`).
fn object_name(cfg: &DbBackupConfig, ts: &str) -> String {
    format!("{}-{ts}.{}", cfg.db_label(), cfg.db_ext())
}

/// The lineage's known generation: a legacy name resolves through the
/// manifest; a name that is not there (foreign, or pruned) stays unproven.
fn resolve_known(recorded: Option<Known>, manifest: &Manifest) -> Option<u64> {
    match recorded {
        Some(Known::Generation(generation)) => Some(generation),
        Some(Known::LegacyName(name)) => manifest.find_name(&name).map(|entry| entry.generation),
        None => None,
    }
}

/// Whether the bytes are unchanged and this lineage owns the newest
/// generation. The caller also checks the newest object is still present;
/// a stale or unproven lineage forces a push instead of skipping a gap.
fn upload_is_redundant(known: Option<u64>, latest: u64, dump_unchanged: bool) -> bool {
    latest > 0 && known == Some(latest) && dump_unchanged
}

/// Whether the manifest's newest generation still names a present object
/// of the recorded size. A missing object, a size change, or a failed
/// check forces the push (durability over bandwidth); this runs only when
/// the dump would otherwise be skipped.
fn newest_backup_present(
    client: &Client,
    cfg: &DbBackupConfig,
    manifest: &Manifest,
    abort: &impl Fn() -> bool,
) -> bool {
    let Some(entry) = manifest.newest_first().next() else {
        return false;
    };
    let key = format!("{}{}", cfg.prefix(), entry.name);
    match client.head(&key, abort) {
        Ok(Some(size)) if size == entry.size => true,
        Ok(Some(size)) => {
            log::err(&format!(
                "db backup: newest object {} is {size} bytes, manifest says {}; re-uploading",
                log::sanitize(&key),
                entry.size
            ));
            false
        }
        Ok(None) => {
            log::err(&format!(
                "db backup: newest object {} is missing; re-uploading",
                log::sanitize(&key)
            ));
            false
        }
        Err(e) => {
            log::err(&format!(
                "db backup: cannot verify newest object {} ({e}); re-uploading",
                log::sanitize(&key)
            ));
            false
        }
    }
}

/// Tick flow, ordering, guards, and the skip decision.
#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::time::Duration;

    use crate::config::{DbBackupConfig, SYNC_TIMEOUT, SyncConfig};

    use super::super::support;
    use super::*;

    /// A missing database is empty: the tick skips before anything is
    /// staged (and before any bucket call — nothing to back up).
    #[test]
    fn tick_skips_a_missing_database() {
        let cfg = support::cfg();
        tick(&cfg, || false);
        assert!(
            !std::path::Path::new(&cfg.staging).exists(),
            "the empty-DB guard must run before staging is created"
        );
    }

    /// A fresh, tableless sqlite file is empty per the same predicate the
    /// restore gate uses: skipped too, though the file exists.
    #[test]
    fn tick_skips_a_tableless_database() {
        let dir = std::env::temp_dir().join(format!("vw-sup-dump-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("db.sqlite3").to_string_lossy().into_owned();
        rusqlite::Connection::open(&db_path).unwrap();
        let mut cfg = support::cfg();
        cfg.db_path = db_path.clone();
        tick(&cfg, || false);
        assert!(!std::path::Path::new(&cfg.staging).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The full object key never doubles the separator between the backup
    /// prefix and the dump name.
    #[test]
    fn object_key_never_doubles_the_slash() {
        for remote in ["r2:bucket", "r2:bucket/sub"] {
            let sync = SyncConfig::new(
                remote.into(),
                "id".into(),
                "secret".into(),
                "http://127.0.0.1:1".into(),
                Duration::from_secs(60),
            )
            .expect("valid test remote");
            let cfg = support::cfg_with_sync(sync);
            let key = format!("{}{}", cfg.prefix(), object_name(&cfg, "20260911T182850Z"));
            assert_eq!(
                key,
                format!("{}sqlite-20260911T182850Z.sqlite3", cfg.prefix())
            );
            assert!(!key.contains("//"), "no doubled separator allowed: {key}");
        }
    }

    /// Skip decisions: only a lineage that owns the newest generation and
    /// byte-identical dump bytes skips. A stale or unproven lineage, or an
    /// empty bucket, always pushes (healing continuity).
    #[test]
    fn skip_requires_current_lineage_and_identical_bytes() {
        assert!(upload_is_redundant(Some(3), 3, true));
        assert!(
            !upload_is_redundant(Some(3), 3, false),
            "changed bytes push"
        );
        assert!(
            !upload_is_redundant(Some(2), 3, true),
            "a stale lineage must push, not skip over a newer backup"
        );
        assert!(
            !upload_is_redundant(None, 3, true),
            "unproven lineage pushes"
        );
        assert!(
            !upload_is_redundant(Some(0), 0, true),
            "an empty bucket needs its first push"
        );
    }

    /// A pre-manifest sidecar name resolves through the manifest; a name
    /// that is not there stays unproven (never guessed).
    #[test]
    fn legacy_names_resolve_through_the_manifest() {
        let manifest = Manifest::from_listing(&[
            ("sqlite-1.sqlite3".to_string(), 1),
            ("sqlite-2.sqlite3".to_string(), 2),
        ]);
        assert_eq!(
            resolve_known(Some(Known::Generation(7)), &manifest),
            Some(7)
        );
        assert_eq!(
            resolve_known(
                Some(Known::LegacyName("sqlite-2.sqlite3".into())),
                &manifest
            ),
            Some(2)
        );
        assert_eq!(
            resolve_known(Some(Known::LegacyName("foreign.sqlite3".into())), &manifest),
            None
        );
        assert_eq!(resolve_known(None, &manifest), None);
    }

    /// A canned HEAD endpoint: one status and an optional Content-Length.
    fn fake_head(status: &'static str, size: Option<u64>) -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let length = size
                    .map(|size| format!("Content-Length: {size}\r\n"))
                    .unwrap_or_default();
                let response = format!("HTTP/1.1 {status}\r\n{length}Connection: close\r\n\r\n");
                let _ = stream.write_all(response.as_bytes());
            }
        });
        addr
    }

    /// A config pointed at the canned endpoint.
    fn head_cfg(addr: std::net::SocketAddr) -> DbBackupConfig {
        let sync = SyncConfig::new(
            "r2:vw-state".into(),
            "id".into(),
            "secret".into(),
            format!("http://{addr}"),
            Duration::from_secs(60),
        )
        .expect("valid test remote");
        support::cfg_with_sync(sync)
    }

    /// A one-entry manifest naming `sqlite-1.sqlite3` at `size` bytes.
    fn head_manifest(size: u64) -> Manifest {
        let mut manifest = Manifest::default();
        manifest.push(Entry {
            generation: 1,
            name: "sqlite-1.sqlite3".into(),
            size,
            sha256: None,
        });
        manifest
    }

    /// A client for the canned endpoint.
    fn head_client(cfg: &DbBackupConfig) -> Client {
        Client::connect(&cfg.sync.target, SYNC_TIMEOUT).expect("test client")
    }

    #[test]
    fn newest_backup_present_accepts_a_matching_size() {
        let cfg = head_cfg(fake_head("200 OK", Some(10)));
        assert!(newest_backup_present(
            &head_client(&cfg),
            &cfg,
            &head_manifest(10),
            &|| false
        ));
    }

    #[test]
    fn newest_backup_present_refuses_a_missing_object() {
        let cfg = head_cfg(fake_head("404 Not Found", None));
        assert!(!newest_backup_present(
            &head_client(&cfg),
            &cfg,
            &head_manifest(10),
            &|| false
        ));
    }

    #[test]
    fn newest_backup_present_refuses_a_size_change() {
        let cfg = head_cfg(fake_head("200 OK", Some(9)));
        assert!(!newest_backup_present(
            &head_client(&cfg),
            &cfg,
            &head_manifest(10),
            &|| false
        ));
    }
}
