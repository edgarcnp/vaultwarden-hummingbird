//! Filesystem safety helpers: capped no-follow reads, exact modes, atomic
//! writes, and descriptor-anchored traversal/publication for untrusted trees.
use std::ffi::CString;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Reserved prefix for supervisor staging files created inside scanned trees.
pub const TEMP_PREFIX: &str = ".vh-tmp-";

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

impl FsError {
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            FsError::Io(e) => e.raw_os_error(),
            _ => None,
        }
    }

    pub fn is_not_found(&self) -> bool {
        self.raw_os_error() == Some(nix::libc::ENOENT)
    }

    pub fn is_symlink_loop(&self) -> bool {
        self.raw_os_error() == Some(nix::libc::ELOOP)
    }

    pub fn is_already_exists(&self) -> bool {
        self.raw_os_error() == Some(nix::libc::EEXIST)
    }
}

impl From<std::io::Error> for FsError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// Process-unique staging file name using the reserved temp prefix.
pub fn temp_file_name() -> String {
    format!("{TEMP_PREFIX}{}", unique_suffix())
}

/// Process-unique suffix safe for temporary names across rapid restarts.
pub fn unique_suffix() -> String {
    static NONCE: OnceLock<String> = OnceLock::new();
    let nonce = NONCE.get_or_init(|| {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{}-{nanos}", std::process::id())
    });
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{nonce}-{seq}")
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
    read_capped_file(file, max_bytes)
}

/// Read a regular file under an absolute path while refusing every symlink
/// component from / down, enforcing a hard byte cap. Used for fixed config
/// and CA paths that must not escape their directories through symlinks.
pub fn read_capped_anchored(path: &Path, max_bytes: usize) -> Result<Vec<u8>, FsError> {
    let file = open_file_anchored(path)?;
    read_capped_file(file, max_bytes)
}

fn read_capped_file(file: File, max_bytes: usize) -> Result<Vec<u8>, FsError> {
    let limit = max_bytes as u64;
    let take = limit.saturating_add(1);
    let mut buf = Vec::new();
    file.take(take).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(FsError::TooLarge { limit: max_bytes });
    }
    Ok(buf)
}

fn open_file_anchored(path: &Path) -> Result<File, FsError> {
    if !path.is_absolute() {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "anchored read requires an absolute path",
        )));
    }
    let mut names: Vec<&str> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(part) => {
                let Some(part) = part.to_str() else {
                    return Err(FsError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "path component is not UTF-8",
                    )));
                };
                names.push(part);
            }
            _ => {
                return Err(FsError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "path contains a dot or prefix component",
                )));
            }
        }
    }
    let Some((name, parents)) = names.split_last() else {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path has no file component",
        )));
    };
    let mut dir = open_dir_root(Path::new("/"), 0)?;
    for parent in parents {
        dir = open_dir_at(dir.as_raw_fd(), parent)?;
    }
    open_file_at(dir.as_raw_fd(), name)
}

fn libc_flags() -> i32 {
    nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC
}

/// Create a file atomically: write a sibling temp file, fsync, set exact mode,
/// rename over the target, then fsync the parent directory.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), FsError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path.file_name().ok_or(FsError::MissingFileName)?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(name);
    temp_name.push(format!(".tmp-{}", unique_suffix()));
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
        let dir = File::open(parent)?;
        sync_dir_fd(dir.as_raw_fd())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Create a directory tree and set the final directory's exact mode through
/// a no-follow descriptor, refusing a symlinked final component.
pub fn ensure_dir(path: &Path, mode: u32) -> Result<(), FsError> {
    std::fs::create_dir_all(path)?;
    let dir = open_dir_root(path, 0)?;
    set_fd_mode(dir.as_raw_fd(), mode)?;
    Ok(())
}

/// Create a root directory only when missing, preserving an existing mode.
pub fn ensure_root_dir(path: &Path, create_mode: u32) -> Result<(), FsError> {
    match std::fs::create_dir(path) {
        Ok(()) => {
            let dir = open_dir_root(path, 0)?;
            set_fd_mode(dir.as_raw_fd(), create_mode)?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = std::fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(FsError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "root path is not a directory",
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ensure_dir(path, create_mode),
        Err(e) => Err(FsError::Io(e)),
    }
}

/// Whether a directory entry is a regular file, directory, symlink, or other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Metadata captured descriptor-relative without following a final symlink.
#[derive(Clone, Copy, Debug)]
pub struct EntryStat {
    pub kind: EntryKind,
    pub size: u64,
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

fn c_name(name: &str) -> Result<CString, FsError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid single-path component",
        )));
    }
    CString::new(name).map_err(|_| {
        FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path component contains NUL",
        ))
    })
}

/// Open an existing directory without following a final symlink.
pub fn open_dir_root(path: &Path, create_mode: u32) -> Result<OwnedFd, FsError> {
    let mut created = false;
    let fd = match open_dir_path(path) {
        Ok(fd) => fd,
        Err(FsError::Io(e)) if e.raw_os_error() == Some(nix::libc::ENOENT) && create_mode != 0 => {
            match std::fs::create_dir(path) {
                Ok(()) => created = true,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(FsError::Io(err)),
            }
            open_dir_path(path)?
        }
        Err(e) => return Err(e),
    };
    if created {
        set_fd_mode(fd.as_raw_fd(), create_mode)?;
    }
    Ok(fd)
}

fn open_dir_path(path: &Path) -> Result<OwnedFd, FsError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        FsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path contains NUL",
        ))
    })?;
    let flags =
        nix::libc::O_RDONLY | nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC;
    let raw = unsafe { nix::libc::open(c_path.as_ptr(), flags) };
    if raw < 0 {
        return Err(FsError::Io(std::io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Open an existing child directory no-follow relative to a parent fd.
pub fn open_dir_at(parent: RawFd, name: &str) -> Result<OwnedFd, FsError> {
    let c = c_name(name)?;
    let flags =
        nix::libc::O_RDONLY | nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC;
    let raw = unsafe { nix::libc::openat(parent, c.as_ptr(), flags) };
    if raw < 0 {
        return Err(FsError::Io(std::io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Open or create a child directory without following symlinks; new
/// directories get `mode`, existing directories keep their mode.
pub fn ensure_dir_at(parent: RawFd, name: &str, mode: u32) -> Result<OwnedFd, FsError> {
    let c = c_name(name)?;
    let flags =
        nix::libc::O_RDONLY | nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC;
    let raw = unsafe { nix::libc::openat(parent, c.as_ptr(), flags) };
    if raw >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(nix::libc::ENOENT) {
        return Err(FsError::Io(err));
    }
    let rc = unsafe { nix::libc::mkdirat(parent, c.as_ptr(), mode as nix::libc::mode_t) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(nix::libc::EEXIST) {
            return Err(FsError::Io(err));
        }
    }
    let raw = unsafe { nix::libc::openat(parent, c.as_ptr(), flags) };
    if raw < 0 {
        return Err(FsError::Io(std::io::Error::last_os_error()));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if rc == 0 {
        set_fd_mode(fd.as_raw_fd(), mode)?;
    }
    Ok(fd)
}

/// Resolve/create a directory tree beneath `root` without following symlinks.
pub fn open_dir_beneath(
    root: &Path,
    components: &[&str],
    create_mode: u32,
) -> Result<OwnedFd, FsError> {
    let mut current = open_dir_root(root, create_mode)?;
    for component in components {
        current = if create_mode != 0 {
            ensure_dir_at(current.as_raw_fd(), component, create_mode)?
        } else {
            open_dir_at(current.as_raw_fd(), component)?
        };
    }
    Ok(current)
}

/// A path under a pinned directory descriptor via /proc/self/fd.
pub fn fd_child_path(dir: &OwnedFd, name: &str) -> Result<PathBuf, FsError> {
    c_name(name)?;
    Ok(PathBuf::from(format!(
        "/proc/self/fd/{}/{}",
        dir.as_raw_fd(),
        name
    )))
}

/// Stat a child entry without following a final symlink; None when absent.
pub fn stat_at(parent: RawFd, name: &str) -> Result<Option<EntryStat>, FsError> {
    let c = c_name(name)?;
    let mut stat = std::mem::MaybeUninit::<nix::libc::stat>::uninit();
    let rc = unsafe {
        nix::libc::fstatat(
            parent,
            c.as_ptr(),
            stat.as_mut_ptr(),
            nix::libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(nix::libc::ENOENT) {
            return Ok(None);
        }
        return Err(FsError::Io(err));
    }
    let st = unsafe { stat.assume_init() };
    let kind = match st.st_mode & nix::libc::S_IFMT {
        nix::libc::S_IFREG => EntryKind::File,
        nix::libc::S_IFDIR => EntryKind::Dir,
        nix::libc::S_IFLNK => EntryKind::Symlink,
        _ => EntryKind::Other,
    };
    Ok(Some(EntryStat {
        kind,
        size: u64::try_from(st.st_size).unwrap_or(0),
        dev: st.st_dev,
        ino: st.st_ino,
        mode: st.st_mode,
        mtime_sec: st.st_mtime,
        mtime_nsec: st.st_mtime_nsec,
        ctime_sec: st.st_ctime,
        ctime_nsec: st.st_ctime_nsec,
    }))
}

/// Open a child file no-follow without blocking on a FIFO.
pub fn open_file_at(parent: RawFd, name: &str) -> Result<File, FsError> {
    let c = c_name(name)?;
    let flags =
        nix::libc::O_RDONLY | nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC;
    let raw = unsafe { nix::libc::openat(parent, c.as_ptr(), flags) };
    if raw < 0 {
        return Err(FsError::Io(std::io::Error::last_os_error()));
    }
    let file = unsafe { File::from_raw_fd(raw) };
    if !file.metadata()?.is_file() {
        return Err(FsError::NotRegularFile);
    }
    Ok(file)
}

/// Publish a same-directory stage to a final name without replacing an
/// existing entry (including a symlink).
pub fn link_at_noreplace(parent: RawFd, from: &str, to: &str) -> Result<(), FsError> {
    let c_from = c_name(from)?;
    let c_to = c_name(to)?;
    let rc = unsafe { nix::libc::linkat(parent, c_from.as_ptr(), parent, c_to.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(FsError::Io(std::io::Error::last_os_error()))
    }
}

/// Remove a child entry relative to a directory descriptor; missing is Ok.
pub fn unlink_at(parent: RawFd, name: &str) -> Result<(), FsError> {
    let c = c_name(name)?;
    let rc = unsafe { nix::libc::unlinkat(parent, c.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(nix::libc::ENOENT) {
            Ok(())
        } else {
            Err(FsError::Io(err))
        }
    }
}

/// Fsync a directory descriptor.
pub fn sync_dir_fd(dir: RawFd) -> Result<(), FsError> {
    let rc = unsafe { nix::libc::fsync(dir) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(nix::libc::EINVAL) || err.raw_os_error() == Some(nix::libc::EROFS)
    {
        return Ok(());
    }
    Err(FsError::Io(err))
}

fn set_fd_mode(fd: RawFd, mode: u32) -> std::io::Result<()> {
    let rc = unsafe { nix::libc::fchmod(fd, mode as nix::libc::mode_t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
