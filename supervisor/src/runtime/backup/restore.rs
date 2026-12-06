//! The boot-time restore path: verify emptiness (fail closed), pull the
//! newest restorable backup, import it. Only a candidate that was fully
//! downloaded and then failed its integrity check falls through to the
//! next older one; a download, staging, or local publication failure
//! refuses the boot outright — a transient failure must never silently
//! downgrade the volume to an older backup, and the vault must never
//! start on partial state.
//!
//! Candidates come from the manifest, newest generation first. Without a
//! manifest (legacy bucket) the name listing is used, and an unreadable
//! manifest falls back to that listing loudly as recovery.

use std::time::{Duration, Instant};

use crate::config::{DB_RESTORE_BUDGET, DbBackupConfig};
use crate::s3::{Expect, GetError, MAX_DB_OBJECT_BYTES};
use crate::util::log;

use super::check::is_empty;
use super::lineage;
use super::staging::sweep_staging;
use super::tools::{Client, client, list_objects, load_manifest};

/// One restore candidate: object key, listed size, and the manifest data
/// that proves its content.
struct Candidate {
    /// Full bucket key to fetch.
    key: String,
    /// Listed size; a download of any other size is refused.
    size: u64,
    /// Manifest hash to verify; `None` when the entry predates v2.
    sha256: Option<String>,
}

/// The bucket's continuity point as observed before the fallback started:
/// its newest generation, or the newest legacy name. A successful import
/// records this, not the older candidate it may have fallen back to.
enum Continuity {
    /// The manifest's newest generation.
    Generation(u64),
    /// The newest name in a pre-manifest bucket listing.
    Name(String),
}

/// Candidate objects and the continuity point they belong to.
struct RestoreCandidates {
    /// Newest first.
    candidates: Vec<Candidate>,
    /// `None` only when the bucket holds no restorable object.
    continuity: Option<Continuity>,
}

/// What the boot-time restore decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// Boot may continue: restore is off, nothing needed restoring, or an
    /// import completed.
    Ready,
    /// A restore was attempted and failed for a durable reason (unlistable
    /// bucket, undecidable DB, failed download or publication); the caller
    /// must not start the vault.
    Failed,
    /// A stop request interrupted the attempt: a clean boot abort.
    Aborted,
}

/// Boot-time restore (opt-in via `SUPERVISOR_DB_BACKUP_RESTORE`): runs
/// before vaultwarden spawns. Acts ONLY on an unambiguously empty DB;
/// ambiguity (unreadable DB, unreachable bucket) fails closed — never
/// overwrites existing data and never starts the vault on state it could
/// not verify. A candidate that downloaded completely but is not a usable
/// database falls through to the next older one; every other failure is
/// durable (`Failed`), so a transient error cannot downgrade the volume to
/// an older backup. "No backup found" is not a failure (a fresh deployment
/// legitimately boots on an empty DB).
pub fn restore_if_empty(cfg: &DbBackupConfig, abort: impl Fn() -> bool + Sync) -> RestoreOutcome {
    restore_if_empty_with_budget(cfg, abort, DB_RESTORE_BUDGET)
}

/// [`restore_if_empty`] with an explicit deadline, so tests can bound the
/// whole fallback instead of waiting on the production budget.
fn restore_if_empty_with_budget(
    cfg: &DbBackupConfig,
    abort: impl Fn() -> bool + Sync,
    budget: Duration,
) -> RestoreOutcome {
    if !cfg.restore {
        return RestoreOutcome::Ready;
    }
    let deadline = Instant::now() + budget;
    let stop = abort;
    let abort = || stop() || Instant::now() >= deadline;
    match is_empty(cfg) {
        Err(e) => {
            log::err(&format!(
                "db restore: cannot verify the DB is empty ({e}); refusing to start \
                 the vault on an undecidable database"
            ));
            return RestoreOutcome::Failed;
        }
        Ok(false) => {
            log::info("db restore: database is not empty; skipped");
            return RestoreOutcome::Ready;
        }
        Ok(true) => {}
    }
    log::info("db restore: database is empty; looking for the newest backup");
    let s3 = match client(cfg) {
        Ok(s3) => s3,
        Err(e) => {
            // The operator asked for a restore and the DB is empty: booting
            // fresh would hide both the misconfiguration and the backups.
            log::err(&format!(
                "db restore: unusable S3 configuration ({e}); refusing to \
                 start on a fresh DB while a restore is requested"
            ));
            return RestoreOutcome::Failed;
        }
    };
    let RestoreCandidates {
        candidates,
        continuity,
    } = match candidates(&s3, cfg, &abort) {
        Ok(candidates) => candidates,
        Err(e) => {
            if stop() {
                return RestoreOutcome::Aborted;
            }
            if Instant::now() >= deadline {
                log::err(
                    "db restore: candidate listing budget exhausted; refusing to start \
                     the vault",
                );
                return RestoreOutcome::Failed;
            }
            log::err(&format!(
                "db restore: cannot list the bucket ({e}); an empty database \
                 against an unreachable bucket is ambiguous, so refusing to \
                 start the vault — the orchestrator will retry"
            ));
            return RestoreOutcome::Failed;
        }
    };
    if candidates.is_empty() {
        log::info(
            "db restore: empty DB and no backup found in the bucket; \
             booting fresh",
        );
        return RestoreOutcome::Ready;
    }
    // A hostile or broken bucket can supply thousands of full-size invalid
    // candidates, and one candidate can stall or run a long integrity check.
    // The deadline is threaded through the download/integrity abort too, so
    // the whole fallback is bounded, not just the gaps between candidates.
    for candidate in candidates {
        if stop() {
            return RestoreOutcome::Aborted;
        }
        if Instant::now() >= deadline {
            log::err("db restore: candidate budget exhausted; refusing to start the vault");
            return RestoreOutcome::Failed;
        }
        log::info(&format!(
            "db restore: importing {}",
            log::sanitize(&candidate.key)
        ));
        match restore_object(&s3, cfg, &candidate, &abort) {
            Attempt::Imported => {
                // Record the bucket's continuity point, not the generation
                // of the candidate that happened to be usable. Falling back
                // to an older dump must not put this lineage "behind" the
                // bucket and jam every later push.
                match &continuity {
                    Some(Continuity::Generation(generation)) => {
                        lineage::write(&cfg.state_dir, &cfg.sidecar_key(), *generation);
                    }
                    Some(Continuity::Name(name)) => {
                        lineage::write_name(&cfg.state_dir, &cfg.sidecar_key(), name);
                    }
                    None => {}
                }
                log::info("db restore: done");
                return RestoreOutcome::Ready;
            }
            Attempt::Invalid => {
                log::err(&format!(
                    "db restore: {} is not a usable database; trying the next older backup",
                    log::sanitize(&candidate.key)
                ));
            }
            Attempt::Failed => {
                if stop() {
                    return RestoreOutcome::Aborted;
                }
                log::err(&format!(
                    "db restore: {} could not be fetched or published; refusing to \
                     fall back to an older backup on a non-corruption failure",
                    log::sanitize(&candidate.key)
                ));
                return RestoreOutcome::Failed;
            }
            Attempt::Aborted => {
                if stop() {
                    return RestoreOutcome::Aborted;
                }
                log::err("db restore: candidate budget exhausted; refusing to start the vault");
                return RestoreOutcome::Failed;
            }
        }
    }
    log::err(
        "db restore: no restorable backup found (every candidate failed its \
         integrity check); refusing to start the vault on partial state",
    );
    RestoreOutcome::Failed
}

/// Candidate backups, newest first: the manifest's generations when it
/// exists, the legacy name listing otherwise — and as recovery when the
/// manifest is unreadable. The import's integrity check still decides what
/// is restorable; this only orders the attempts.
fn candidates(
    s3: &Client,
    cfg: &DbBackupConfig,
    abort: &impl Fn() -> bool,
) -> anyhow::Result<RestoreCandidates> {
    match load_manifest(s3, cfg, abort) {
        // A manifest, even an empty one, is authoritative: only its
        // entries are restorable candidates. An absent manifest is the
        // legacy layout; an unreadable one falls back to the listing as
        // recovery, with the integrity check still deciding.
        Ok(Some(manifest)) => Ok(RestoreCandidates {
            continuity: (!manifest.is_empty()).then(|| Continuity::Generation(manifest.latest())),
            candidates: manifest
                .newest_first()
                .map(|entry| Candidate {
                    key: format!("{}{}", cfg.prefix(), entry.name),
                    size: entry.size,
                    sha256: entry.sha256.clone(),
                })
                .collect(),
        }),
        Ok(None) => legacy_candidates(s3, cfg, abort),
        Err(e) => {
            log::err(&format!(
                "db restore: cannot read the manifest ({e}); falling back to the \
                 name listing"
            ));
            legacy_candidates(s3, cfg, abort)
        }
    }
}

/// The pre-manifest view: listed names newest-first, sizes from the
/// listing, lineage recorded as a name (rewritten as a generation once a
/// push persists a manifest).
fn legacy_candidates(
    s3: &Client,
    cfg: &DbBackupConfig,
    abort: &impl Fn() -> bool,
) -> anyhow::Result<RestoreCandidates> {
    let listed = list_objects(s3, cfg, abort)?;
    // The listing sorts ascending, so its last entry is the newest name.
    let continuity = listed
        .last()
        .map(|(name, _)| Continuity::Name(name.clone()));
    Ok(RestoreCandidates {
        candidates: listed
            .into_iter()
            .rev()
            .map(|(name, size)| Candidate {
                key: format!("{}{name}", cfg.prefix()),
                size,
                sha256: None,
            })
            .collect(),
        continuity,
    })
}

/// Boot-time lineage adoption (`SUPERVISOR_DB_BACKUP_ADOPT=true`): the
/// flag declares the bucket authoritative for this data volume, so a
/// non-empty database adopts the bucket's newest generation — an upgrade
/// from before the guard existed, a volume the operator knows matches the
/// bucket, or a stale sidecar after a crash (the remedy the refusal
/// message names; it must work even when a stale sidecar is present).
/// Deliberately separate from `RESTORE`: the flag that arms a normal boot
/// restore must never silently bless a foreign or stale database. Without
/// `ADOPT` the tick refuses, loudly, and nothing is guessed.
pub fn adopt_lineage(cfg: &DbBackupConfig, abort: impl Fn() -> bool) {
    if !cfg.adopt {
        return;
    }
    if !matches!(is_empty(cfg), Ok(false)) {
        return;
    }
    let Ok(s3) = client(cfg) else {
        return;
    };
    match load_manifest(&s3, cfg, &abort) {
        Ok(Some(manifest)) if !manifest.is_empty() => {
            let generation = manifest.latest();
            lineage::write(&cfg.state_dir, &cfg.sidecar_key(), generation);
            log::info(&format!(
                "db backup: adopted generation {generation} as this database's lineage"
            ));
        }
        Ok(_) => {
            // Legacy bucket: adopt the newest listed name; the next push
            // persists a manifest and rewrites this as a generation.
            if let Ok(mut listed) = list_objects(&s3, cfg, &abort)
                && let Some((name, _)) = listed.pop()
            {
                lineage::write_name(&cfg.state_dir, &cfg.sidecar_key(), &name);
                log::info(&format!(
                    "db backup: adopted {name} as this database's lineage"
                ));
            }
        }
        Err(e) => log::err(&format!(
            "db backup: cannot read the manifest ({e}); not adopting — the first \
             tick refuses and names the remedy"
        )),
    }
}

/// Outcome of one candidate attempt.
enum Attempt {
    /// The candidate was downloaded and imported.
    Imported,
    /// Downloaded completely, but not a usable database: the caller may
    /// try the next older candidate.
    Invalid,
    /// Could not be downloaded, staged, or published: never fall back.
    Failed,
    /// A stop request interrupted the integrity check.
    Aborted,
}

/// Download one candidate into staging, verify integrity, import; on a
/// successful import record its lineage. Any failure leaves the live DB
/// untouched (the download is atomic and the import links, and the staged
/// copy is removed on every path). The `Invalid`/`Failed` distinction is
/// what decides whether the caller may try an older candidate.
fn restore_object(
    s3: &Client,
    cfg: &DbBackupConfig,
    candidate: &Candidate,
    abort: &(impl Fn() -> bool + Sync),
) -> Attempt {
    if !sweep_staging(&cfg.staging) {
        return Attempt::Failed;
    }
    let staged = format!("{}/restore-{}", cfg.staging, cfg.db_label());
    match s3.get(
        &candidate.key,
        &staged,
        Expect {
            size: Some(candidate.size),
            sha256: candidate.sha256.as_deref(),
            max_bytes: MAX_DB_OBJECT_BYTES,
            mode: 0o600,
        },
        abort,
    ) {
        // The manifest names an object that is absent or definitively
        // invalid (missing, wrong size, too large). The integrity check
        // cannot run; this candidate is unusable, so the caller may try the
        // next older one.
        Err(GetError::Missing | GetError::Invalid(_)) => {
            log::err(&format!(
                "db restore: {} is missing or invalid; trying the next older backup",
                log::sanitize(&candidate.key)
            ));
            return Attempt::Invalid;
        }
        Err(GetError::Aborted) => return Attempt::Aborted,
        // A transport/local failure is different: falling back could
        // silently downgrade the volume on a transient error.
        Err(e) => {
            log::err(&format!("db restore: download failed ({e})"));
            return Attempt::Failed;
        }
        Ok(()) => {}
    }
    let imported = super::sqlite::import(&staged, &cfg.db_path, abort);
    let _ = std::fs::remove_file(&staged);
    match imported {
        Ok(()) => Attempt::Imported,
        Err(super::sqlite::ImportError::Invalid) => Attempt::Invalid,
        Err(super::sqlite::ImportError::Local) => Attempt::Failed,
        Err(super::sqlite::ImportError::Aborted) => Attempt::Aborted,
    }
}

#[cfg(test)]
mod tests;
