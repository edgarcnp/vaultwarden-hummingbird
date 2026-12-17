use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use vh_domain::ctx::{Cancel, Ctx};
use vh_platform::sqlite::{ImportError, SqliteError, dump, import, is_empty};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-sqlite-{}-{}-{}",
        name,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn ctx() -> Ctx {
    Ctx::unbounded(Cancel::new())
}

fn make_db(path: &std::path::Path, rows: usize) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, value TEXT NOT NULL);",
    )
    .unwrap();
    for i in 0..rows {
        conn.execute(
            "INSERT INTO items (value) VALUES (?1)",
            [format!("row-{i}")],
        )
        .unwrap();
    }
}

fn row_count(path: &std::path::Path) -> i64 {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    conn.query_row("SELECT count(*) FROM items", [], |r| r.get::<_, i64>(0))
        .unwrap()
}

#[test]
fn emptiness_is_fail_closed_for_corrupt_or_unreadable_files() {
    let dir = scratch("empty");
    assert!(is_empty(&dir.join("missing"), &ctx()).unwrap());
    let fresh = dir.join("fresh.sqlite3");
    drop(rusqlite::Connection::open(&fresh).unwrap());
    assert!(is_empty(&fresh, &ctx()).unwrap(), "no user tables is empty");
    let used = dir.join("used.sqlite3");
    make_db(&used, 1);
    assert!(!is_empty(&used, &ctx()).unwrap());
    let corrupt = dir.join("corrupt.sqlite3");
    std::fs::write(
        &corrupt,
        b"not a sqlite database at all, just garbage bytes",
    )
    .unwrap();
    assert!(
        is_empty(&corrupt, &ctx()).is_err(),
        "corrupt must not look empty"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dump_then_import_round_trips_data_with_exact_modes_and_cleans_wal_siblings() {
    let dir = scratch("roundtrip");
    let live = dir.join("live.sqlite3");
    make_db(&live, 25);
    let staged = dir.join("staged.sqlite3");
    dump(&live, &staged, &ctx()).unwrap();
    assert_eq!(
        std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let target = dir.join("target.sqlite3");
    std::fs::write(dir.join("target.sqlite3-wal"), b"stale wal").unwrap();
    std::fs::write(dir.join("target.sqlite3-shm"), b"stale shm").unwrap();
    import(&staged, &target, &ctx()).unwrap();
    assert_eq!(row_count(&target), 25);
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o660
    );
    assert!(!dir.join("target.sqlite3-wal").exists());
    assert!(!dir.join("target.sqlite3-shm").exists());
    let leftovers: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("restore") || n.starts_with(".vh-tmp-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp restore files left: {leftovers:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restore_staging_is_not_blocked_by_predictable_legacy_names() {
    let dir = scratch("staging-name");
    let source = dir.join("source.sqlite3");
    make_db(&source, 4);
    let staged = dir.join("staged.sqlite3");
    dump(&source, &staged, &ctx()).unwrap();
    let target = dir.join("target.sqlite3");
    let legacy_dir = dir.join(format!(".target.sqlite3.restore-{}-0", std::process::id()));
    std::fs::create_dir(&legacy_dir).unwrap();

    import(&staged, &target, &ctx()).unwrap();
    assert_eq!(row_count(&target), 4);
    assert!(
        legacy_dir.is_dir(),
        "unrelated legacy directory must not be removed"
    );
    let leftovers: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".vh-tmp-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp restore files left: {leftovers:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn import_refuses_non_empty_live_database_and_preserves_its_rows() {
    let dir = scratch("no-overwrite");
    let source = dir.join("source.sqlite3");
    make_db(&source, 3);
    let staged = dir.join("staged.sqlite3");
    dump(&source, &staged, &ctx()).unwrap();
    let live = dir.join("live.sqlite3");
    make_db(&live, 7);
    let err = import(&staged, &live, &ctx()).unwrap_err();
    assert!(matches!(err, ImportError::Local), "got {err:?}");
    assert_eq!(row_count(&live), 7);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn import_classifies_corrupt_candidate_as_invalid_and_local_failures_as_local() {
    let dir = scratch("classify");
    let staged = dir.join("staged.sqlite3");
    std::fs::write(&staged, b"garbage bytes that are not sqlite").unwrap();
    let target = dir.join("target.sqlite3");
    let err = import(&staged, &target, &ctx()).unwrap_err();
    assert!(matches!(err, ImportError::Invalid), "got {err:?}");
    assert!(!target.exists());

    let missing = dir.join("missing-staged.sqlite3");
    let err = import(&missing, &target, &ctx()).unwrap_err();
    assert!(
        matches!(err, ImportError::Local),
        "missing staged is local, got {err:?}"
    );

    let link = dir.join("link.sqlite3");
    std::os::unix::fs::symlink(&staged, &link).unwrap();
    let err = import(&link, &target, &ctx()).unwrap_err();
    assert!(
        matches!(err, ImportError::Local),
        "symlink staged is local, got {err:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expired_context_aborts_dump_and_import() {
    let dir = scratch("abort");
    let live = dir.join("live.sqlite3");
    make_db(&live, 2);
    let staged = dir.join("staged.sqlite3");
    let expired = Ctx::at(
        Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("past"),
        Cancel::new(),
    );
    let empty_err = is_empty(&live, &expired).unwrap_err();
    assert!(
        matches!(empty_err, SqliteError::Aborted),
        "got {empty_err:?}"
    );
    assert!(dump(&live, &staged, &expired).is_err());
    assert!(
        !staged.exists(),
        "failed dump must not leave a partial dump"
    );
    dump(&live, &staged, &ctx()).unwrap();
    let target = dir.join("target.sqlite3");
    assert!(matches!(
        import(&staged, &target, &expired).unwrap_err(),
        ImportError::Aborted
    ));
    assert!(!target.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zero_byte_staged_database_is_rejected_as_invalid() {
    let dir = scratch("zero-byte");
    let staged = dir.join("staged.sqlite3");
    std::fs::write(&staged, b"").unwrap();
    let target = dir.join("target.sqlite3");
    let err = import(&staged, &target, &ctx()).unwrap_err();
    assert!(
        matches!(err, ImportError::Invalid),
        "zero-byte staged must be invalid, got {err:?}"
    );
    assert!(!target.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_sqlite_header_is_classified_invalid() {
    let dir = scratch("header");
    let staged = dir.join("staged.sqlite3");
    let mut bytes = b"SQLite format 3\0".to_vec();
    bytes.extend_from_slice(&[0xff; 128]);
    std::fs::write(&staged, bytes).unwrap();
    let target = dir.join("target.sqlite3");
    let err = import(&staged, &target, &ctx()).unwrap_err();
    assert!(
        matches!(err, ImportError::Invalid),
        "corrupt header must be invalid, got {err:?}"
    );
    assert!(!target.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sibling_removal_failure_is_fail_closed_and_leaves_live_database() {
    let dir = scratch("siblings");
    let source = dir.join("source.sqlite3");
    make_db(&source, 2);
    let staged = dir.join("staged.sqlite3");
    dump(&source, &staged, &ctx()).unwrap();
    let target = dir.join("target.sqlite3");
    let wal = dir.join("target.sqlite3-wal");
    std::fs::create_dir(&wal).unwrap();
    let err = import(&staged, &target, &ctx()).unwrap_err();
    assert!(
        matches!(err, ImportError::Local),
        "sibling removal error must be local, got {err:?}"
    );
    assert!(
        !target.exists(),
        "database must not be published when stale siblings cannot be removed"
    );
    assert!(wal.is_dir());
    let _ = std::fs::remove_dir_all(&dir);
}
