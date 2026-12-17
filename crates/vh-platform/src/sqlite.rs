//! SQLite adapter: fail-closed emptiness, VACUUM INTO dumps, and no-replace import.
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OpenFlags};
use vh_domain::ctx::Ctx;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum SqliteError {
    Io(std::io::Error),
    Db(rusqlite::Error),
    Aborted,
}

impl fmt::Display for SqliteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SqliteError::Io(e) => write!(f, "sqlite io error: {e}"),
            SqliteError::Db(e) => write!(f, "sqlite error: {e}"),
            SqliteError::Aborted => f.write_str("sqlite operation aborted"),
        }
    }
}

impl std::error::Error for SqliteError {}

impl From<std::io::Error> for SqliteError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rusqlite::Error> for SqliteError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Db(value)
    }
}

/// Only corrupt candidates may fall through to an older backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    Invalid,
    Local,
    Aborted,
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportError::Invalid => f.write_str("staged database is corrupt or not a database"),
            ImportError::Local => f.write_str("local restore failure"),
            ImportError::Aborted => f.write_str("restore aborted"),
        }
    }
}

impl std::error::Error for ImportError {}

fn open_read_only(path: &Path) -> Result<Connection, rusqlite::Error> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(Duration::from_secs(30))?;
    Ok(conn)
}

/// True only when the database has no user tables; missing file is empty, but
/// corrupt, unreadable, or symlinked paths are errors (never silently empty).
pub fn is_empty(path: &Path) -> Result<bool, SqliteError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(SqliteError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "database path is not a regular file",
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(SqliteError::Io(e)),
    }
    let conn = open_read_only(path)?;
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND lower(name) NOT GLOB 'sqlite_*'",
        [],
        |row| row.get(0),
    )?;
    Ok(count == 0)
}

/// Dump the database with VACUUM INTO into a fresh staging path (mode 0600).
pub fn dump(db_path: &Path, dst_path: &Path, ctx: &Ctx) -> Result<(), SqliteError> {
    ctx.check().map_err(|_| SqliteError::Aborted)?;
    if dst_path.exists() {
        return Err(SqliteError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "dump destination already exists",
        )));
    }
    let conn = open_read_only(db_path)?;
    let dst = dst_path.to_str().ok_or_else(|| {
        SqliteError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "staging path is not UTF-8",
        ))
    })?;
    ctx.check().map_err(|_| SqliteError::Aborted)?;
    let dumped = conn.execute("VACUUM INTO ?1", [dst]);
    if let Err(e) = dumped {
        let _ = std::fs::remove_file(dst_path);
        return Err(SqliteError::Db(e));
    }
    if ctx.check().is_err() {
        let _ = std::fs::remove_file(dst_path);
        return Err(SqliteError::Aborted);
    }
    let result = (|| -> Result<(), SqliteError> {
        let file = OpenOptions::new().read(true).open(dst_path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.sync_all()?;
        if let Some(parent) = dst_path.parent() {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(dst_path);
    }
    result
}

/// Verify and publish a staged database over an absent or provably empty live
/// path using no-replace hard-link publication. Local failures never map to
/// Invalid; only a proven corrupt candidate does.
pub fn import(staged: &Path, db_path: &Path, ctx: &Ctx) -> Result<(), ImportError> {
    if ctx.check().is_err() {
        return Err(ImportError::Aborted);
    }
    match std::fs::symlink_metadata(staged) {
        Ok(meta) if meta.file_type().is_file() => {}
        _ => return Err(ImportError::Local),
    }
    let check = verify_integrity(staged)?;
    if check != "ok" {
        return Err(ImportError::Invalid);
    }
    if ctx.check().is_err() {
        return Err(ImportError::Aborted);
    }
    // Refuse a non-empty live database up front.
    match live_is_empty(db_path)? {
        true => {}
        false => return Err(ImportError::Local),
    }
    let parent = db_path.parent().ok_or(ImportError::Local)?;
    let name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(ImportError::Local)?;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".{name}.restore-{}-{seq}", std::process::id()));
    let result = publish_copy(staged, db_path, &temp, ctx);
    let _ = std::fs::remove_file(&temp);
    result?;
    remove_live_siblings(db_path);
    let live = File::open(db_path).map_err(|_| ImportError::Local)?;
    live.sync_all().map_err(|_| ImportError::Local)?;
    File::open(parent)
        .map_err(|_| ImportError::Local)?
        .sync_all()
        .map_err(|_| ImportError::Local)?;
    Ok(())
}

fn verify_integrity(staged: &Path) -> Result<String, ImportError> {
    let conn = open_read_only(staged).map_err(|_| ImportError::Local)?;
    match conn.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0)) {
        Ok(value) => Ok(value),
        Err(e) => match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => Err(ImportError::Invalid),
            Some(ErrorCode::OperationInterrupted) => Err(ImportError::Aborted),
            _ => Err(ImportError::Local),
        },
    }
}

fn live_is_empty(db_path: &Path) -> Result<bool, ImportError> {
    match std::fs::symlink_metadata(db_path) {
        Ok(meta) if meta.file_type().is_file() => is_empty(db_path).map_err(|_| ImportError::Local),
        Ok(_) => Err(ImportError::Local),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(ImportError::Local),
    }
}

fn publish_copy(staged: &Path, db_path: &Path, temp: &Path, ctx: &Ctx) -> Result<(), ImportError> {
    let mut src = crate::fs::open_read_nofollow(staged).map_err(|_| ImportError::Local)?;
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(temp)
        .map_err(|_| ImportError::Local)?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        if ctx.check().is_err() {
            return Err(ImportError::Aborted);
        }
        let n = src.read(&mut buf).map_err(|_| ImportError::Local)?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).map_err(|_| ImportError::Local)?;
    }
    dst.sync_all().map_err(|_| ImportError::Local)?;
    dst.set_permissions(std::fs::Permissions::from_mode(0o660))
        .map_err(|_| ImportError::Local)?;
    drop(dst);
    if ctx.check().is_err() {
        return Err(ImportError::Aborted);
    }
    // Re-verify emptiness at the last moment, then remove the empty live file
    // so no-replace hard_link is the publication primitive.
    match live_is_empty(db_path)? {
        true => {}
        false => return Err(ImportError::Local),
    }
    match std::fs::remove_file(db_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ImportError::Local),
    }
    std::fs::hard_link(temp, db_path).map_err(|_| ImportError::Local)?;
    Ok(())
}

fn remove_live_siblings(db_path: &Path) {
    let Some(name) = db_path.file_name() else {
        return;
    };
    let Some(parent) = db_path.parent() else {
        return;
    };
    let mut prefixes: Vec<PathBuf> = Vec::with_capacity(3);
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut os = name.to_os_string();
        os.push(suffix);
        prefixes.push(parent.join(os));
    }
    for path in prefixes {
        let _ = std::fs::remove_file(path);
    }
}
