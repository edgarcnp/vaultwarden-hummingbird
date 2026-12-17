//! SQLite adapter: fail-closed emptiness, VACUUM INTO dumps, and no-replace import.
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OpenFlags};
use vh_domain::ctx::Ctx;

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

fn open_read_only(path: &Path, ctx: &Ctx) -> Result<Connection, SqliteError> {
    ctx.check().map_err(|_| SqliteError::Aborted)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let cap = Duration::from_secs(30);
    let timeout = ctx.remaining().map_or(cap, |left| left.min(cap));
    conn.busy_timeout(timeout)?;
    Ok(conn)
}

fn install_interrupt(conn: &mut Connection, ctx: &Ctx) -> Result<(), SqliteError> {
    let ctx = ctx.clone();
    conn.progress_handler(1000, Some(move || ctx.check().is_err()))
        .map_err(SqliteError::Db)
}

/// True only when the database has no user tables; missing file is empty, but
/// corrupt, unreadable, or symlinked paths are errors (never silently empty).
pub fn is_empty(path: &Path, ctx: &Ctx) -> Result<bool, SqliteError> {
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
    let conn = open_read_only(path, ctx)?;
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
    let mut conn = open_read_only(db_path, ctx)?;
    install_interrupt(&mut conn, ctx)?;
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
        return Err(map_db_error(e));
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
        Ok(meta) if meta.file_type().is_file() && meta.len() > 0 => {}
        Ok(meta) if meta.file_type().is_file() => return Err(ImportError::Invalid),
        _ => return Err(ImportError::Local),
    }
    let check = verify_integrity(staged, ctx)?;
    if check != "ok" {
        return Err(ImportError::Invalid);
    }
    if ctx.check().is_err() {
        return Err(ImportError::Aborted);
    }
    // Refuse a non-empty live database up front.
    match live_is_empty(db_path, ctx)? {
        true => {}
        false => return Err(ImportError::Local),
    }
    let parent = db_path.parent().ok_or(ImportError::Local)?;
    let (temp, dst) = create_restore_temp(parent)?;
    let result = publish_copy(staged, db_path, &temp, dst, ctx);
    let _ = std::fs::remove_file(&temp);
    result?;
    let live = File::open(db_path).map_err(|_| ImportError::Local)?;
    live.sync_all().map_err(|_| ImportError::Local)?;
    File::open(parent)
        .map_err(|_| ImportError::Local)?
        .sync_all()
        .map_err(|_| ImportError::Local)?;
    Ok(())
}

fn classify_sqlite_error(error: rusqlite::Error) -> ImportError {
    match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => ImportError::Invalid,
        Some(ErrorCode::OperationInterrupted) => ImportError::Aborted,
        _ => ImportError::Local,
    }
}

fn map_db_error(error: rusqlite::Error) -> SqliteError {
    if error.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) {
        SqliteError::Aborted
    } else {
        SqliteError::Db(error)
    }
}

fn verify_integrity(staged: &Path, ctx: &Ctx) -> Result<String, ImportError> {
    let mut conn = open_read_only(staged, ctx).map_err(|e| match e {
        SqliteError::Aborted => ImportError::Aborted,
        SqliteError::Db(error) => classify_sqlite_error(error),
        SqliteError::Io(_) => ImportError::Local,
    })?;
    install_interrupt(&mut conn, ctx).map_err(|_| ImportError::Local)?;
    match conn.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0)) {
        Ok(value) => Ok(value),
        Err(e) => Err(classify_sqlite_error(e)),
    }
}

fn live_is_empty(db_path: &Path, ctx: &Ctx) -> Result<bool, ImportError> {
    match std::fs::symlink_metadata(db_path) {
        Ok(meta) if meta.file_type().is_file() => {
            is_empty(db_path, ctx).map_err(|_| ImportError::Local)
        }
        Ok(_) => Err(ImportError::Local),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(ImportError::Local),
    }
}

fn create_restore_temp(parent: &Path) -> Result<(PathBuf, File), ImportError> {
    for _ in 0..8 {
        let temp = parent.join(crate::fs::temp_file_name());
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(&temp)
        {
            Ok(file) => return Ok((temp, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(ImportError::Local),
        }
    }
    Err(ImportError::Local)
}

fn publish_copy(
    staged: &Path,
    db_path: &Path,
    temp: &Path,
    mut dst: File,
    ctx: &Ctx,
) -> Result<(), ImportError> {
    let mut src = crate::fs::open_read_nofollow(staged).map_err(|_| ImportError::Local)?;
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
    match live_is_empty(db_path, ctx)? {
        true => {}
        false => return Err(ImportError::Local),
    }
    remove_live_siblings(db_path)?;
    match std::fs::remove_file(db_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ImportError::Local),
    }
    std::fs::hard_link(temp, db_path).map_err(|_| ImportError::Local)?;
    Ok(())
}

fn remove_live_siblings(db_path: &Path) -> Result<(), ImportError> {
    let Some(name) = db_path.file_name() else {
        return Err(ImportError::Local);
    };
    let Some(parent) = db_path.parent() else {
        return Err(ImportError::Local);
    };
    let mut prefixes: Vec<PathBuf> = Vec::with_capacity(3);
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut os = name.to_os_string();
        os.push(suffix);
        prefixes.push(parent.join(os));
    }
    for path in prefixes {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(ImportError::Local),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_handler_interrupts_a_cancelled_operation() {
        let cancel = vh_domain::ctx::Cancel::new();
        cancel.cancel();
        let ctx = Ctx::unbounded(cancel);
        let mut conn = Connection::open_in_memory().unwrap();
        install_interrupt(&mut conn, &ctx).unwrap();
        let err = conn
            .execute(
                "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 100000000) SELECT count(*) FROM cnt",
                [],
            )
            .unwrap_err();
        assert_eq!(
            err.sqlite_error_code(),
            Some(ErrorCode::OperationInterrupted)
        );
    }
}
