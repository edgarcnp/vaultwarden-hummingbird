//! Filesystem safety helpers: capped no-follow reads, exact modes, atomic writes.
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum FsError {
    Io(std::io::Error),
    TooLarge { limit: usize },
    NotRegularFile,
    MissingParent,
    MissingFileName,
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FsError::Io(e) => write!(f, "io error: {e}"),
            FsError::TooLarge { limit } => write!(f, "file exceeds {limit} byte cap"),
            FsError::NotRegularFile => f.write_str("not a regular file"),
            FsError::MissingParent => f.write_str("path has no parent directory"),
            FsError::MissingFileName => f.write_str("path has no file name"),
        }
    }
}

impl std::error::Error for FsError {}

impl From<std::io::Error> for FsError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// Open a regular file without following a final symlink or blocking on a FIFO.
pub fn open_read_nofollow(path: &Path) -> Result<File, FsError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc_flags())
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(FsError::NotRegularFile);
    }
    Ok(file)
}

/// Read a regular file without following a final symlink or blocking on a FIFO,
/// enforcing a hard byte cap.
pub fn read_capped(path: &Path, max_bytes: usize) -> Result<Vec<u8>, FsError> {
    let file = open_read_nofollow(path)?;
    let limit = max_bytes as u64;
    let take = limit.saturating_add(1);
    let mut buf = Vec::new();
    file.take(take).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(FsError::TooLarge { limit: max_bytes });
    }
    Ok(buf)
}

fn libc_flags() -> i32 {
    nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC
}

/// Create a file atomically: write a sibling temp file, fsync, set exact mode,
/// rename over the target, then fsync the parent directory.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), FsError> {
    let parent = path.parent().ok_or(FsError::MissingParent)?;
    let name = path.file_name().ok_or(FsError::MissingFileName)?;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(name);
    temp_name.push(format!(".tmp-{}-{seq}", std::process::id()));
    let temp = parent.join(temp_name);
    let result = (|| -> Result<(), FsError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(&temp)?;
        file.write_all(data)?;
        file.sync_all()?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        drop(file);
        std::fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Create a directory tree and set the final directory's exact mode.
pub fn ensure_dir(path: &Path, mode: u32) -> Result<(), FsError> {
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Return the parent directory path for callers that need to fsync it.
pub fn parent_dir(path: &Path) -> Result<PathBuf, FsError> {
    path.parent()
        .map(Path::to_path_buf)
        .ok_or(FsError::MissingParent)
}
