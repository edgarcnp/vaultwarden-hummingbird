//! Identity-scoped backup lineage and last-dump-hash sidecars.
use wh_domain::backup::{decode_lineage, encode_lineage};
use wh_domain::config::S3Settings;
use wh_domain::content::ContentHash;
use wh_domain::ctx::Ctx;
use wh_domain::paths::Layout;
use wh_platform::fs;

use crate::identity::sidecar_identity;
use crate::sidecar_io::{read_optional, write_if_changed};

const MAX_BYTES: usize = 1024 * 1024;
const LAST_HEADER: &str = "wh-backup-last-v1";

#[derive(Debug, Default)]
pub struct BackupSidecars {
    pub lineage: Option<u64>,
    pub last_hash: Option<ContentHash>,
}

impl BackupSidecars {
    pub fn load(layout: &Layout, s3: &S3Settings) -> Result<Self, String> {
        let id = sidecar_identity(s3)?;
        let dir = layout.sidecars_dir();
        let lineage = load_lineage(&dir.join(format!("backup-lineage-{id}.txt")))?;
        let last_hash = load_last(&dir.join(format!("backup-last-{id}.txt")))?;
        Ok(Self { lineage, last_hash })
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
    let mut lines = text.lines();
    match lines.next() {
        Some(LAST_HEADER) => {}
        _ => return Err("invalid last-hash sidecar header".into()),
    }
    let hash_line = lines
        .next()
        .ok_or_else(|| "missing last-hash sidecar hash".to_string())?;
    if lines.next().is_some() {
        return Err("unexpected extra last-hash sidecar line".into());
    }
    let hash = ContentHash::parse(hash_line)
        .map_err(|e| format!("invalid last-hash sidecar hash: {e}"))?;
    Ok(Some(hash))
}
