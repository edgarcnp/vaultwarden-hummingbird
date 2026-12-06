//! The anchored local scan and the partial sweep. Policy (which paths are
//! durable) stays in the parent module; this module only enumerates and
//! cleans the real trees.

use std::path::Path;

use nix::dir::{Dir, Type};
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use nix::unistd::{UnlinkatFlags, unlinkat};

use crate::util::fs::is_real_dir;

use super::{DATA_TREES, MAX_SCAN_DEPTH, MAX_SCAN_ENTRIES, Roots, STATE_TREES, is_synced_file};

/// Why a scan could not prove the complete durable set. A push must refuse
/// rather than treat a partial scan as "these files were deleted".
#[derive(Debug)]
pub(crate) enum ScanError {
    /// A stop request interrupted the walk.
    Aborted,
    /// A configured root is missing or not a real directory.
    MissingRoot(String),
    /// A directory is nested deeper than [`MAX_SCAN_DEPTH`].
    TooDeep(String),
    /// The walk materialized more than [`MAX_SCAN_ENTRIES`] entries.
    TooManyEntries,
    /// A directory could not be read.
    Io {
        /// The path being scanned when the error occurred.
        path: String,
        /// The underlying I/O failure.
        source: std::io::Error,
    },
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aborted => f.write_str("aborted"),
            Self::MissingRoot(path) => write!(f, "{path} is not a real directory"),
            Self::TooDeep(path) => write!(f, "{path} is deeper than {MAX_SCAN_DEPTH} levels"),
            Self::TooManyEntries => {
                write!(f, "more than {MAX_SCAN_ENTRIES} entries")
            }
            Self::Io { path, source } => write!(f, "cannot scan {path}: {source}"),
        }
    }
}

/// Wrap an errno from the anchored walk as a scan failure.
fn scan_io(path: &Path, error: nix::errno::Errno) -> ScanError {
    ScanError::Io {
        path: path.to_string_lossy().into_owned(),
        source: std::io::Error::from_raw_os_error(error as i32),
    }
}

/// Wrap a standard I/O error as a scan failure for the given path.
fn std_io(path: &Path, source: std::io::Error) -> ScanError {
    ScanError::Io {
        path: path.to_string_lossy().into_owned(),
        source,
    }
}

/// Directory-open flags for the walk: read-only, no symlink follow, close-on-exec.
const DIR_FLAGS: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

/// Open a tree root without following a final symlink. `Ok(None)` is a
/// missing tree (a fresh volume); every other failure is a failed scan.
fn open_root(path: &Path) -> Result<Option<Dir>, ScanError> {
    match Dir::open(path, DIR_FLAGS, Mode::empty()) {
        Ok(dir) => Ok(Some(dir)),
        Err(Errno::ENOENT) => Ok(None),
        Err(e) => Err(scan_io(path, e)),
    }
}

/// Open one child directory relative to an already-open descriptor. The
/// descriptor anchor plus O_NOFOLLOW is what makes a symlink swap fail
/// instead of redirecting the walk.
fn open_child(dir: &Dir, name: &std::ffi::CStr, path: &Path) -> Result<Dir, ScanError> {
    Dir::openat(dir, name, DIR_FLAGS, Mode::empty()).map_err(|e| scan_io(path, e))
}

/// A flat synced file: a regular file is a source, a missing path is not,
/// and other types are not followed. A permission/I/O error is a failed
/// scan, never "absent".
fn flat_file(path: &Path, rel: &str, files: &mut Vec<String>) -> Result<(), ScanError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            files.push(rel.to_string());
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(std_io(path, e)),
    }
}

/// Walk one tree through directory descriptors. Directory entries are
/// collected first (the iterator borrows the descriptor), then each child is
/// opened relative to it with O_NOFOLLOW.
fn scan_tree(
    dir: &mut Dir,
    rel: &str,
    state_file: Option<&str>,
    abort: &impl Fn() -> bool,
    depth: usize,
    entries: &mut usize,
    files: &mut Vec<String>,
) -> Result<(), ScanError> {
    if depth > MAX_SCAN_DEPTH {
        return Err(ScanError::TooDeep(rel.to_string()));
    }
    let mut listed: Vec<(std::ffi::CString, Type)> = Vec::new();
    for entry in dir.iter() {
        if abort() {
            return Err(ScanError::Aborted);
        }
        let entry = entry.map_err(|e| scan_io(Path::new(rel), e))?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        *entries += 1;
        if *entries > MAX_SCAN_ENTRIES {
            return Err(ScanError::TooManyEntries);
        }
        let Some(kind) = entry.file_type() else {
            return Err(ScanError::Io {
                path: rel.to_string(),
                source: std::io::Error::other("unknown directory entry type"),
            });
        };
        listed.push((name.to_owned(), kind));
    }
    for (name, kind) in listed {
        if abort() {
            return Err(ScanError::Aborted);
        }
        let Some(name_str) = name.to_str().ok() else {
            continue; // non-UTF-8 names never enter the durable set
        };
        let path_rel = format!("{rel}/{name_str}");
        match kind {
            Type::Directory => {
                let child_path = Path::new(&path_rel);
                let mut child = open_child(dir, name.as_c_str(), child_path)?;
                scan_tree(
                    &mut child,
                    &path_rel,
                    state_file,
                    abort,
                    depth + 1,
                    entries,
                    files,
                )?;
            }
            Type::File if is_synced_file(&path_rel, state_file) => {
                files.push(path_rel);
            }
            Type::File => {}
            // Never follow a symlink; special files are not sync sources.
            _ => {}
        }
    }
    Ok(())
}

/// Scan one tree root; a missing root is an empty tree, not a failure.
fn scan_root(
    path: &Path,
    rel: &str,
    state_file: Option<&str>,
    abort: &impl Fn() -> bool,
    entries: &mut usize,
    files: &mut Vec<String>,
) -> Result<(), ScanError> {
    let Some(mut dir) = open_root(path)? else {
        return Ok(());
    };
    scan_tree(&mut dir, rel, state_file, abort, 0, entries, files)
}

/// The durable set's files as bucket-relative paths, across both local volumes
/// (production) or one scratch directory (tests). A scan that cannot prove the
/// complete set is an error, never an empty set: only the latter feeds deletions.
pub(crate) fn local_synced_files(
    roots: &Roots,
    state_file: Option<&str>,
    abort: &impl Fn() -> bool,
) -> Result<Vec<String>, ScanError> {
    for root in [&roots.data, &roots.state] {
        if !is_real_dir(&root.to_string_lossy()) {
            return Err(ScanError::MissingRoot(root.to_string_lossy().into_owned()));
        }
    }
    let mut files = Vec::new();
    let mut entries = 0usize;

    let identity = roots.state.join("tailscale");
    flat_file(
        &identity.join("tailscaled.state"),
        "tailscaled.state",
        &mut files,
    )?;
    if let Some(state) = state_file
        && state != "tailscaled.state"
    {
        flat_file(&identity.join(state), state, &mut files)?;
    }
    for tree in STATE_TREES {
        scan_root(
            &identity.join(tree),
            tree,
            state_file,
            abort,
            &mut entries,
            &mut files,
        )?;
    }

    flat_file(&roots.data.join("config.json"), "config.json", &mut files)?;
    // rsa_key* lives flat at the data root. Enumerate it through the same
    // anchored descriptor, so a directory swap cannot redirect the walk.
    let Some(mut data) = open_root(&roots.data)? else {
        return Err(ScanError::MissingRoot(
            roots.data.to_string_lossy().into_owned(),
        ));
    };
    for entry in data.iter() {
        if abort() {
            return Err(ScanError::Aborted);
        }
        let entry = entry.map_err(|e| scan_io(&roots.data, e))?;
        entries += 1;
        if entries > MAX_SCAN_ENTRIES {
            return Err(ScanError::TooManyEntries);
        }
        let Some(kind) = entry.file_type() else {
            return Err(ScanError::Io {
                path: roots.data.to_string_lossy().into_owned(),
                source: std::io::Error::other("unknown directory entry type"),
            });
        };
        if kind != Type::File {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str().ok() else {
            continue;
        };
        if name.starts_with("rsa_key") && is_synced_file(name, state_file) {
            files.push(name.to_string());
        }
    }
    for tree in DATA_TREES {
        scan_root(
            &roots.data.join(tree),
            tree,
            state_file,
            abort,
            &mut entries,
            &mut files,
        )?;
    }

    // The invariant both directions share: what push may upload is exactly
    // what pull may write.
    files.retain(|file| is_synced_file(file, state_file));
    files.sort();
    files.dedup();
    Ok(files)
}

/// Remove supervisor `.vw-part` staging leftovers at both roots and inside the
/// synced trees, returning how many were removed. User `.part` files and
/// staging directories outside the trees are never touched.
pub(crate) fn clear_partials(roots: &Roots, _state_file: Option<&str>) -> usize {
    let mut removed = 0;
    let mut budget = MAX_SCAN_ENTRIES;
    clear_flat(&roots.data, &mut removed, &mut budget);
    if roots.state != roots.data {
        clear_flat(&roots.state, &mut removed, &mut budget);
        clear_flat(&roots.state.join("tailscale"), &mut removed, &mut budget);
    }
    for tree in DATA_TREES {
        clear_recursive(&roots.data.join(tree), &mut removed, &mut budget);
    }
    for tree in STATE_TREES {
        clear_recursive(
            &roots.state.join("tailscale").join(tree),
            &mut removed,
            &mut budget,
        );
    }
    removed
}

/// Open a directory for the partial sweep; a missing or symlinked root is
/// skipped, never followed.
fn open_cleanup_dir(path: &Path) -> Option<Dir> {
    match Dir::open(path, DIR_FLAGS, Mode::empty()) {
        Ok(dir) => Some(dir),
        Err(Errno::ENOENT) => None,
        Err(_) => None, // a symlinked/unreadable root is never followed
    }
}

/// Unlink `.vw-part` entries in one directory, optionally descending into
/// subdirectories, within the shared depth and entry budget.
fn clear_entries(
    dir: &mut Dir,
    removed: &mut usize,
    depth: usize,
    budget: &mut usize,
    recurse: bool,
) {
    if depth > MAX_SCAN_DEPTH {
        return;
    }
    let mut listed = Vec::new();
    for entry in dir.iter() {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let Some(kind) = entry.file_type() else {
            continue;
        };
        if listed.len() >= MAX_SCAN_ENTRIES {
            return;
        }
        listed.push((name.to_owned(), kind));
    }
    for (name, kind) in listed {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let Some(name_str) = name.to_str().ok() else {
            continue;
        };
        if name_str.ends_with(crate::util::fs::PART_SUFFIX) {
            // A FIFO/socket/device at a temp name is a crafted hang, not
            // a half-download; unlink everything but a directory (which
            // unlinkat would refuse anyway).
            if !matches!(kind, Type::Directory)
                && unlinkat(&*dir, name.as_c_str(), UnlinkatFlags::NoRemoveDir).is_ok()
            {
                *removed += 1;
            }
        } else if recurse
            && kind == Type::Directory
            && let Ok(mut child) = open_child(dir, name.as_c_str(), Path::new(name_str))
        {
            clear_entries(&mut child, removed, depth + 1, budget, true);
        }
    }
}

/// Sweep one flat directory for `.vw-part` leftovers.
fn clear_flat(path: &Path, removed: &mut usize, budget: &mut usize) {
    if let Some(mut dir) = open_cleanup_dir(path) {
        clear_entries(&mut dir, removed, 0, budget, false);
    }
}

/// Sweep one directory tree for `.vw-part` leftovers.
fn clear_recursive(path: &Path, removed: &mut usize, budget: &mut usize) {
    if let Some(mut dir) = open_cleanup_dir(path) {
        clear_entries(&mut dir, removed, 0, budget, true);
    }
}
