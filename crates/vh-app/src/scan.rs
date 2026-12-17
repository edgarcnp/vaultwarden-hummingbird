//! Safe scan of the durable-set allowlist using descriptor-anchored,
//! no-follow traversal and hashing through the opened descriptor.
use std::collections::BTreeMap;
use std::fmt;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::MetadataExt;

use vh_domain::ctx::Ctx;
use vh_domain::paths::{Layout, RelativePath};
use vh_domain::sync::LocalFile;
use vh_platform::fs::{self, EntryKind};
use vh_platform::hash::sha256_open_file;

/// Hard cap for one sync object.
pub const MAX_OBJECT_BYTES: usize = 1024 * 1024 * 1024;
/// Bound on entries materialized by one scan. The manifest read/write cap is
/// 4 MiB (~40k paths); refusing a larger local tree keeps hostile or broken
/// trees from exhausting PID 1.
const MAX_SCAN_ENTRIES: usize = 50_000;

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

#[derive(Default)]
struct ScanBudget {
    entries: usize,
}

impl ScanBudget {
    fn record(&mut self) -> Result<(), ScanError> {
        let next = self
            .entries
            .checked_add(1)
            .ok_or_else(|| invalid("scan exceeded maximum entry count"))?;
        if next > MAX_SCAN_ENTRIES {
            return Err(invalid(format!(
                "scan exceeded {MAX_SCAN_ENTRIES}-entry limit"
            )));
        }
        self.entries = next;
        Ok(())
    }
}

pub fn scan_local(
    layout: &Layout,
    ctx: &Ctx,
) -> Result<BTreeMap<RelativePath, LocalFile>, ScanError> {
    ctx.check().map_err(|_| ScanError::Aborted)?;
    let mut out = BTreeMap::new();
    let mut budget = ScanBudget::default();

    match fs::open_dir_root(&layout.node_dir(), 0) {
        Ok(node_root) => {
            scan_single_at(
                node_root.as_raw_fd(),
                "node/state",
                "tailscaled.state",
                &mut out,
                &mut budget,
                ctx,
            )?;
            scan_tree_root(
                node_root.as_raw_fd(),
                "certs",
                "node/certs",
                &mut out,
                &mut budget,
                ctx,
            )?;
        }
        Err(err) if err.is_not_found() => {}
        Err(err) => return Err(invalid(format!("node: cannot open directory: {err}"))),
    }

    match fs::open_dir_root(layout.data_root(), 0) {
        Ok(data_root) => {
            for (logical, name) in [
                ("vault/config.json", "config.json"),
                ("vault/rsa_key.pem", "rsa_key.pem"),
                ("vault/rsa_key.pub.pem", "rsa_key.pub.pem"),
            ] {
                scan_single_at(
                    data_root.as_raw_fd(),
                    logical,
                    name,
                    &mut out,
                    &mut budget,
                    ctx,
                )?;
            }
            for tree in ["attachments", "sends"] {
                scan_tree_root(
                    data_root.as_raw_fd(),
                    tree,
                    &format!("vault/{tree}"),
                    &mut out,
                    &mut budget,
                    ctx,
                )?;
            }
        }
        Err(err) if err.is_not_found() => {}
        Err(err) => return Err(invalid(format!("vault: cannot open directory: {err}"))),
    }
    Ok(out)
}

fn scan_tree_root(
    parent: RawFd,
    name: &str,
    prefix: &str,
    out: &mut BTreeMap<RelativePath, LocalFile>,
    budget: &mut ScanBudget,
    ctx: &Ctx,
) -> Result<(), ScanError> {
    let dir = match fs::open_dir_at(parent, name) {
        Ok(dir) => dir,
        Err(err) if err.is_not_found() => return Ok(()),
        Err(err) => {
            return Err(invalid(format!("{prefix}: cannot open directory: {err}")));
        }
    };
    scan_tree_at(&dir, prefix, out, budget, ctx)
}

fn scan_single_at(
    parent: RawFd,
    logical: &str,
    name: &str,
    out: &mut BTreeMap<RelativePath, LocalFile>,
    budget: &mut ScanBudget,
    ctx: &Ctx,
) -> Result<(), ScanError> {
    ctx.check().map_err(|_| ScanError::Aborted)?;
    let rel = RelativePath::parse(logical).map_err(|e| invalid(e.to_string()))?;
    budget.record()?;
    read_file_at(parent, name, &rel, out, ctx)
}

fn read_file_at(
    parent: RawFd,
    name: &str,
    rel: &RelativePath,
    out: &mut BTreeMap<RelativePath, LocalFile>,
    ctx: &Ctx,
) -> Result<(), ScanError> {
    let file = match fs::open_file_at(parent, name) {
        Ok(file) => file,
        Err(err) if err.is_not_found() => return Ok(()),
        Err(err) if err.is_symlink_loop() => {
            return Err(invalid(format!("{rel}: refusing symlink")));
        }
        Err(err) => return Err(invalid(format!("{rel}: cannot open file: {err}"))),
    };
    let before = file
        .metadata()
        .map_err(|e| invalid(format!("{rel}: cannot inspect file: {e}")))?;
    if !before.is_file() {
        return Err(invalid(format!("{rel}: not a regular file")));
    }
    add_open_file(rel, &file, &before, out, ctx)
}

fn add_open_file(
    rel: &RelativePath,
    file: &std::fs::File,
    before: &std::fs::Metadata,
    out: &mut BTreeMap<RelativePath, LocalFile>,
    ctx: &Ctx,
) -> Result<(), ScanError> {
    let size = before.len();
    if size > MAX_OBJECT_BYTES as u64 {
        return Err(invalid(format!("{rel}: exceeds maximum object size")));
    }
    let hash = sha256_open_file(file, MAX_OBJECT_BYTES, ctx).map_err(|e| match e {
        vh_platform::hash::HashError::Aborted => ScanError::Aborted,
        other => invalid(format!("{rel}: cannot hash: {other}")),
    })?;
    let after = file
        .metadata()
        .map_err(|e| invalid(format!("{rel}: cannot re-inspect: {e}")))?;
    let unchanged = after.dev() == before.dev()
        && after.ino() == before.ino()
        && after.len() == size
        && after.mtime() == before.mtime()
        && after.mtime_nsec() == before.mtime_nsec()
        && after.ctime() == before.ctime()
        && after.ctime_nsec() == before.ctime_nsec();
    if !unchanged || !after.is_file() {
        return Err(invalid(format!("{rel}: file changed during scan")));
    }
    out.insert(rel.clone(), LocalFile { hash, size });
    Ok(())
}

fn scan_tree_at(
    dir: &std::os::fd::OwnedFd,
    prefix: &str,
    out: &mut BTreeMap<RelativePath, LocalFile>,
    budget: &mut ScanBudget,
    ctx: &Ctx,
) -> Result<(), ScanError> {
    let proc_path = format!("/proc/self/fd/{}", dir.as_raw_fd());
    let entries = std::fs::read_dir(&proc_path)
        .map_err(|e| invalid(format!("{prefix}: cannot read directory: {e}")))?;
    for entry in entries {
        ctx.check().map_err(|_| ScanError::Aborted)?;
        let entry = entry.map_err(|e| invalid(format!("{prefix}: cannot read entry: {e}")))?;
        let os_name = entry.file_name();
        let name = os_name
            .to_str()
            .ok_or_else(|| invalid(format!("{prefix}: non-UTF-8 entry name")))?;
        // Supervisor staging files are reserved and never synced, even if
        // left behind by a crash mid-restore.
        if name.starts_with(fs::TEMP_PREFIX) {
            continue;
        }
        // Validate before any filesystem operation so unsafe names cannot
        // reach diagnostics, recursion, or syscalls.
        let logical = format!("{prefix}/{name}");
        let rel = RelativePath::parse(&logical)
            .map_err(|e| invalid(format!("{prefix}: invalid entry path: {e}")))?;
        budget.record()?;
        let stat = fs::stat_at(dir.as_raw_fd(), name)
            .map_err(|e| invalid(format!("{rel}: cannot inspect: {e}")))?;
        let Some(stat) = stat else {
            continue;
        };
        match stat.kind {
            EntryKind::Symlink => {
                return Err(invalid(format!("{rel}: refusing symlink")));
            }
            EntryKind::Dir => {
                let child = fs::open_dir_at(dir.as_raw_fd(), name)
                    .map_err(|e| invalid(format!("{rel}: cannot open directory: {e}")))?;
                scan_tree_at(&child, rel.as_str(), out, budget, ctx)?;
            }
            EntryKind::File => {
                read_file_at(dir.as_raw_fd(), name, &rel, out, ctx)?;
            }
            EntryKind::Other => {
                return Err(invalid(format!("{rel}: unsupported file type")));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_budget_rejects_entries_over_the_limit() {
        let mut budget = ScanBudget::default();
        for _ in 0..MAX_SCAN_ENTRIES {
            budget.record().expect("within cap");
        }
        assert!(
            matches!(budget.record(), Err(ScanError::Invalid(_))),
            "entry over cap must be refused"
        );
    }
}
