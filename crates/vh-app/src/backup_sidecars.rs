//! Identity-scoped backup lineage and last-dump-hash sidecars.
use vh_domain::backup::{decode_lineage, encode_lineage};
use vh_domain::config::S3Settings;
use vh_domain::content::ContentHash;
use vh_domain::ctx::Ctx;
use vh_domain::paths::Layout;
use vh_domain::sidecar::strict_lines;
use vh_platform::fs;

use crate::identity::sidecar_identity;
use crate::sidecar_io::{read_optional, write_if_changed};

const MAX_BYTES: usize = 1024 * 1024;
const LAST_HEADER: &str = "vh-backup-last-v1";
const RESTORE_HEADER: &str = "vh-backup-restore-v1";

#[derive(Debug, Default)]
pub struct BackupSidecars {
    pub lineage: Option<u64>,
    pub last_hash: Option<ContentHash>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreIntent {
    pub generation: u64,
    pub hash: ContentHash,
}

pub fn load_restore_intent(
    layout: &Layout,
    s3: &S3Settings,
) -> Result<Option<RestoreIntent>, String> {
    let id = sidecar_identity(s3)?;
    let path = layout
        .sidecars_dir()
        .join(format!("backup-restore-{id}.txt"));
    let Some(bytes) = read_optional(&path, MAX_BYTES)? else {
        return Ok(None);
    };
    let text =
        std::str::from_utf8(&bytes).map_err(|_| "restore intent is not UTF-8".to_string())?;
    let lines = strict_lines(text).map_err(|e| format!("invalid restore intent: {e}"))?;
    match lines.first().copied() {
        Some(RESTORE_HEADER) => {}
        _ => return Err("invalid restore intent header".into()),
    }
    let generation_line = lines
        .get(1)
        .copied()
        .ok_or_else(|| "missing restore intent generation".to_string())?;
    let generation = generation_line
        .parse::<u64>()
        .map_err(|_| "invalid restore intent generation".to_string())?;
    let hash_line = lines
        .get(2)
        .copied()
        .ok_or_else(|| "missing restore intent hash".to_string())?;
    if lines.len() > 3 {
        return Err("unexpected extra restore intent line".into());
    }
    let hash =
        ContentHash::parse(hash_line).map_err(|e| format!("invalid restore intent hash: {e}"))?;
    Ok(Some(RestoreIntent { generation, hash }))
}

pub fn save_restore_intent(
    layout: &Layout,
    s3: &S3Settings,
    generation: u64,
    hash: &ContentHash,
) -> Result<(), String> {
    let id = sidecar_identity(s3)?;
    let dir = layout.sidecars_dir();
    fs::ensure_dir(&dir, 0o700).map_err(|e| format!("cannot create sidecar dir: {e}"))?;
    let body = format!("{RESTORE_HEADER}\n{generation}\n{hash}\n");
    fs::write_atomic(
        &dir.join(format!("backup-restore-{id}.txt")),
        body.as_bytes(),
        0o600,
    )
    .map_err(|e| format!("cannot write restore intent: {e}"))
}

pub fn clear_restore_intent(layout: &Layout, s3: &S3Settings) -> Result<(), String> {
    let id = sidecar_identity(s3)?;
    let path = layout
        .sidecars_dir()
        .join(format!("backup-restore-{id}.txt"));
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot remove restore intent: {e}")),
    }
}

impl BackupSidecars {
    pub fn load(layout: &Layout, s3: &S3Settings) -> Result<Self, String> {
        let id = sidecar_identity(s3)?;
        let dir = layout.sidecars_dir();
        let lineage = load_lineage(&dir.join(format!("backup-lineage-{id}.txt")))?;
        let last_hash = load_last(&dir.join(format!("backup-last-{id}.txt")))?;
        Ok(Self { lineage, last_hash })
    }

    /// Persist the exact snapshot, removing a sidecar that was absent before.
    pub fn save_exact(&self, layout: &Layout, s3: &S3Settings) -> Result<(), String> {
        let id = sidecar_identity(s3)?;
        let dir = layout.sidecars_dir();
        fs::ensure_dir(&dir, 0o700).map_err(|e| format!("cannot create sidecar dir: {e}"))?;
        let lineage_path = dir.join(format!("backup-lineage-{id}.txt"));
        match self.lineage {
            Some(generation) => {
                write_if_changed(&lineage_path, encode_lineage(generation).as_bytes())?
            }
            None => remove_if_present(&lineage_path)?,
        }
        let last_path = dir.join(format!("backup-last-{id}.txt"));
        match &self.last_hash {
            Some(hash) => {
                let body = format!("{LAST_HEADER}\n{hash}\n");
                write_if_changed(&last_path, body.as_bytes())?;
            }
            None => remove_if_present(&last_path)?,
        }
        Ok(())
    }

    pub fn save(&self, layout: &Layout, s3: &S3Settings, ctx: &Ctx) -> Result<(), String> {
        ctx.check()
            .map_err(|_| "sidecar save aborted".to_string())?;
        let id = sidecar_identity(s3)?;
        let dir = layout.sidecars_dir();
        fs::ensure_dir(&dir, 0o700).map_err(|e| format!("cannot create sidecar dir: {e}"))?;
        if let Some(generation) = self.lineage {
            write_if_changed(
                &dir.join(format!("backup-lineage-{id}.txt")),
                encode_lineage(generation).as_bytes(),
            )?;
        }
        if let Some(hash) = &self.last_hash {
            let body = format!("{LAST_HEADER}\n{hash}\n");
            write_if_changed(&dir.join(format!("backup-last-{id}.txt")), body.as_bytes())?;
        }
        Ok(())
    }
}

fn remove_if_present(path: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot remove sidecar: {e}")),
    }
}

fn load_lineage(path: &std::path::Path) -> Result<Option<u64>, String> {
    let Some(bytes) = read_optional(path, MAX_BYTES)? else {
        return Ok(None);
    };
    let text =
        std::str::from_utf8(&bytes).map_err(|_| "lineage sidecar is not UTF-8".to_string())?;
    let generation =
        decode_lineage(text, MAX_BYTES).map_err(|e| format!("invalid lineage sidecar: {e}"))?;
    Ok(Some(generation))
}

fn load_last(path: &std::path::Path) -> Result<Option<ContentHash>, String> {
    let Some(bytes) = read_optional(path, MAX_BYTES)? else {
        return Ok(None);
    };
    let text =
        std::str::from_utf8(&bytes).map_err(|_| "last-hash sidecar is not UTF-8".to_string())?;
    let lines = strict_lines(text).map_err(|e| format!("invalid last-hash sidecar: {e}"))?;
    match lines.first().copied() {
        Some(LAST_HEADER) => {}
        _ => return Err("invalid last-hash sidecar header".into()),
    }
    let hash_line = lines
        .get(1)
        .copied()
        .ok_or_else(|| "missing last-hash sidecar hash".to_string())?;
    if lines.len() > 2 {
        return Err("unexpected extra last-hash sidecar line".into());
    }
    let hash = ContentHash::parse(hash_line)
        .map_err(|e| format!("invalid last-hash sidecar hash: {e}"))?;
    Ok(Some(hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn temp_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vh-backup-sidecar-{name}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_file(&dir);
        dir
    }

    #[test]
    fn restore_intent_and_last_sidecars_require_strict_line_endings() {
        let path = temp_path("last");
        for bad in [
            format!("{LAST_HEADER}\n{}", "a".repeat(64)),
            format!("{LAST_HEADER}\r\n{}\r\n", "a".repeat(64)),
            format!("{LAST_HEADER}\n{}\n\n", "a".repeat(64)),
        ] {
            std::fs::write(&path, &bad).unwrap();
            assert!(load_last(&path).is_err(), "accepted {bad:?}");
        }
        let good = format!("{LAST_HEADER}\n{}\n", "a".repeat(64));
        std::fs::write(&path, &good).unwrap();
        assert!(load_last(&path).is_ok());
        let _ = std::fs::remove_file(&path);

        let intent = format!("{RESTORE_HEADER}\n1\n{}\n", "a".repeat(64));
        let lines = vh_domain::sidecar::strict_lines(&intent).unwrap();
        assert_eq!(lines.len(), 3);
        assert!(vh_domain::sidecar::strict_lines(&format!("{RESTORE_HEADER}\r\n1\r\n")).is_err());
        assert!(vh_domain::sidecar::strict_lines(&format!("{RESTORE_HEADER}\n1")).is_err());
    }
}
