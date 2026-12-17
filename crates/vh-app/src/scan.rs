//! Safe scan of the durable-set allowlist.
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use vh_domain::ctx::Ctx;
use vh_domain::paths::{Layout, RelativePath};
use vh_domain::sync::LocalFile;
use vh_platform::hash::sha256_file;

/// Hard cap for one sync object.
pub const MAX_OBJECT_BYTES: usize = 1024 * 1024 * 1024;

#[derive(Debug)]
pub enum ScanError {
    Aborted,
    Invalid(String),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::Aborted => f.write_str("scan aborted"),
            ScanError::Invalid(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ScanError {}

fn invalid(msg: impl Into<String>) -> ScanError {
    ScanError::Invalid(msg.into())
}

pub fn scan_local(
    layout: &Layout,
    ctx: &Ctx,
) -> Result<BTreeMap<RelativePath, LocalFile>, ScanError> {
    ctx.check().map_err(|_| ScanError::Aborted)?;
    let mut out = BTreeMap::new();
    scan_single(
        layout,
        "node/state",
        &layout.node_state_file(),
        &mut out,
        ctx,
    )?;
    scan_tree(layout, "node/certs", &layout.node_cert_dir(), &mut out, ctx)?;
    scan_single(
        layout,
        "vault/config.json",
        &layout.data_root().join("config.json"),
        &mut out,
        ctx,
    )?;
    scan_single(
        layout,
        "vault/rsa_key.pem",
        &layout.data_root().join("rsa_key.pem"),
        &mut out,
        ctx,
    )?;
    scan_single(
        layout,
        "vault/rsa_key.pub.pem",
        &layout.data_root().join("rsa_key.pub.pem"),
        &mut out,
        ctx,
    )?;
    scan_tree(
        layout,
        "vault/attachments",
        &layout.data_root().join("attachments"),
        &mut out,
        ctx,
    )?;
    scan_tree(
        layout,
        "vault/sends",
        &layout.data_root().join("sends"),
        &mut out,
        ctx,
    )?;
    Ok(out)
}

fn scan_single(
    layout: &Layout,
    logical: &str,
    path: &Path,
    out: &mut BTreeMap<RelativePath, LocalFile>,
    ctx: &Ctx,
) -> Result<(), ScanError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(invalid(format!("{logical}: cannot inspect file: {e}"))),
    };
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        return Err(invalid(format!("{logical}: refusing symlink")));
    }
    if !file_type.is_file() {
        return Err(invalid(format!("{logical}: not a regular file")));
    }
    let rel = RelativePath::parse(logical).map_err(|e| invalid(e.to_string()))?;
    add_file(layout, rel, path, meta, out, ctx)
}

fn scan_tree(
    layout: &Layout,
    prefix: &str,
    dir: &Path,
    out: &mut BTreeMap<RelativePath, LocalFile>,
    ctx: &Ctx,
) -> Result<(), ScanError> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(invalid(format!("{prefix}: cannot inspect directory: {e}"))),
    };
    if meta.file_type().is_symlink() {
        return Err(invalid(format!("{prefix}: refusing symlinked directory")));
    }
    if !meta.is_dir() {
        return Err(invalid(format!("{prefix}: expected a directory")));
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|e| invalid(format!("{prefix}: cannot read directory: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| invalid(format!("{prefix}: cannot read entry: {e}")))?;
        ctx.check().map_err(|_| ScanError::Aborted)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| invalid(format!("{prefix}: non-UTF-8 entry name")))?;
        let child = entry.path();
        let logical = format!("{prefix}/{name}");
        let rel = RelativePath::parse(&logical)
            .map_err(|e| invalid(format!("{prefix}: invalid entry name: {e}")))?;
        let meta = std::fs::symlink_metadata(&child)
            .map_err(|e| invalid(format!("{logical}: cannot inspect: {e}")))?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            return Err(invalid(format!("{logical}: refusing symlink")));
        }
        if file_type.is_dir() {
            scan_tree(layout, &logical, &child, out, ctx)?;
        } else if file_type.is_file() {
            add_file(layout, rel, &child, meta, out, ctx)?;
        } else {
            return Err(invalid(format!("{logical}: unsupported file type")));
        }
    }
    Ok(())
}

fn add_file(
    _layout: &Layout,
    rel: RelativePath,
    path: &Path,
    meta: std::fs::Metadata,
    out: &mut BTreeMap<RelativePath, LocalFile>,
    ctx: &Ctx,
) -> Result<(), ScanError> {
    ctx.check().map_err(|_| ScanError::Aborted)?;
    let size = meta.len();
    if size > MAX_OBJECT_BYTES as u64 {
        return Err(invalid(format!("{rel}: exceeds maximum object size")));
    }
    let hash = sha256_file(path, MAX_OBJECT_BYTES)
        .map_err(|e| invalid(format!("{rel}: cannot hash: {e}")))?;
    ctx.check().map_err(|_| ScanError::Aborted)?;
    let after = std::fs::symlink_metadata(path)
        .map_err(|e| invalid(format!("{rel}: cannot re-inspect: {e}")))?;
    if !after.file_type().is_file() || after.len() != size {
        return Err(invalid(format!("{rel}: file changed during scan")));
    }
    out.insert(rel, LocalFile { hash, size });
    Ok(())
}
