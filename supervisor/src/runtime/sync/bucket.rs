//! Bucket metadata over the in-crate S3 client: the manifest and
//! tombstone objects, shared by the pull and push paths. Key naming and the
//! read caps live here so both directions cannot drift.

use crate::config::{SYNC_TIMEOUT, SyncConfig};
use crate::s3::Client;
use crate::util::log;

use super::manifest::{MANIFEST_NAME, MAX_MANIFEST_BYTES, Manifest};
use super::synced::is_synced_file;
use super::tombstone::{MAX_TOMBSTONES_BYTES, TOMBSTONES_NAME, Tombstones};

/// Build the client for one sync run; a construction failure is a
/// failed run (logged, non-fatal).
pub(super) fn build(cfg: &SyncConfig) -> Option<Client> {
    match Client::connect(&cfg.target, SYNC_TIMEOUT) {
        Ok(c) => Some(c),
        Err(e) => {
            log::err(&format!("state sync: {e}; continuing"));
            None
        }
    }
}

/// The manifest's bucket key (inside the sync prefix).
fn manifest_key(cfg: &SyncConfig) -> String {
    format!("{}{MANIFEST_NAME}", cfg.prefix())
}

/// The tombstone list's bucket key (inside the sync prefix).
fn tombstones_key(cfg: &SyncConfig) -> String {
    format!("{}{TOMBSTONES_NAME}", cfg.prefix())
}

/// Load the deletion list. `Ok(None)` = never written (legacy bucket); an
/// `Err` means it exists but cannot be trusted — callers must not overwrite
/// it or resurrect its paths.
pub(super) fn load_tombstones(
    client: &Client,
    cfg: &SyncConfig,
    abort: &impl Fn() -> bool,
) -> anyhow::Result<Option<Tombstones>> {
    match client.get_optional_text(&tombstones_key(cfg), MAX_TOMBSTONES_BYTES, abort)? {
        Some(text) => Tombstones::parse(&text).map(Some),
        None => Ok(None),
    }
}

/// Publish the tombstone list, refusing to write past the read cap.
pub(super) fn store_tombstones(
    client: &Client,
    cfg: &SyncConfig,
    tombstones: &Tombstones,
    abort: &impl Fn() -> bool,
) -> anyhow::Result<()> {
    let rendered = tombstones.render();
    anyhow::ensure!(
        rendered.len() as u64 <= MAX_TOMBSTONES_BYTES,
        "refusing to write a tombstone list over the {MAX_TOMBSTONES_BYTES}-byte read cap"
    );
    client.put_bytes(&tombstones_key(cfg), rendered.as_bytes(), abort)
}

/// Load the manifest; `Ok(None)` = none yet (legacy layout or first run).
pub(super) fn load_manifest(
    client: &Client,
    cfg: &SyncConfig,
    abort: &impl Fn() -> bool,
) -> anyhow::Result<Option<Manifest>> {
    match client.get_optional_text(&manifest_key(cfg), MAX_MANIFEST_BYTES, abort)? {
        Some(text) => {
            let mut manifest = Manifest::parse(&text)?;
            let dropped = manifest.retain(|rel| is_synced_file(rel, cfg.state_file.as_deref()));
            if dropped > 0 {
                log::err(&format!(
                    "state sync: ignoring {dropped} manifest entries outside the durable set"
                ));
            }
            Ok(Some(manifest))
        }
        None => Ok(None),
    }
}

/// Publish the manifest, refusing to write past the read cap so the next pull
/// can always read it back.
pub(super) fn store_manifest(
    client: &Client,
    cfg: &SyncConfig,
    manifest: &Manifest,
    abort: &impl Fn() -> bool,
) -> anyhow::Result<()> {
    let rendered = manifest.render();
    // Never write a manifest the next pull could not read back (the read
    // path caps at MAX_MANIFEST_BYTES).
    anyhow::ensure!(
        rendered.len() as u64 <= MAX_MANIFEST_BYTES,
        "refusing to write a manifest over the {MAX_MANIFEST_BYTES}-byte read cap"
    );
    client.put_bytes(&manifest_key(cfg), rendered.as_bytes(), abort)
}
