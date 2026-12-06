//! Restore gating, candidate fallback, budget, and adoption tests.

use std::io::{Read, Write};
use std::net::TcpListener;

use crate::config::SyncConfig;
use std::time::Duration;

use super::super::support;
use super::*;

#[test]
fn restore_noop_when_disabled() {
    assert_eq!(
        restore_if_empty(&support::cfg(), || false),
        RestoreOutcome::Ready
    );
}

/// An S3 endpoint that answers `GET .../manifest` with 404 (no
/// manifest yet) and ListObjectsV2 with an empty bucket. Handles
/// every request in order — the restore path asks for the manifest
/// first. Local stub, no credentials needed (the client signs, the
/// stub ignores it).
fn serve_empty_bucket() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else {
                continue;
            };
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]);
            let (status, body) = if request.contains("manifest") {
                ("404 Not Found", String::new())
            } else {
                (
                    "200 OK",
                    String::from_utf8(crate::runtime::test_support::empty_listing())
                        .expect("list XML is UTF-8"),
                )
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/xml\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes());
            let _ = sock.write_all(body.as_bytes());
        }
    });
    format!("http://{addr}")
}

/// A genuinely empty, listable bucket is not a failure: a fresh
/// deployment legitimately boots on an empty DB.
#[test]
fn restore_with_no_backup_found_is_not_fatal() {
    let endpoint = serve_empty_bucket();
    let sync = SyncConfig::new(
        "r2:vw-restore-stub".into(),
        "id".into(),
        "secret".into(),
        endpoint,
        Duration::from_secs(60),
    )
    .expect("valid test remote");
    let mut cfg = support::cfg_with_sync(sync);
    cfg.restore = true;
    let dir = std::env::temp_dir().join(format!("vw-sup-rstub-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    cfg.db_path = dir.join("db.sqlite3").to_string_lossy().into_owned();
    rusqlite::Connection::open(&cfg.db_path).unwrap();
    assert_eq!(restore_if_empty(&cfg, || false), RestoreOutcome::Ready);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An unreachable bucket against an empty database is ambiguous:
/// refusing is fatal, and the orchestrator retries the boot.
#[test]
fn restore_refuses_an_unlistable_bucket() {
    let sync = SyncConfig::new(
        "r2:vw-restore-dead".into(),
        "id".into(),
        "secret".into(),
        "http://127.0.0.1:1".into(),
        Duration::from_secs(60),
    )
    .expect("valid test remote");
    let mut cfg = support::cfg_with_sync(sync);
    cfg.restore = true;
    let dir = std::env::temp_dir().join(format!("vw-sup-rdead-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    cfg.db_path = dir.join("db.sqlite3").to_string_lossy().into_owned();
    rusqlite::Connection::open(&cfg.db_path).unwrap();
    assert_eq!(restore_if_empty(&cfg, || false), RestoreOutcome::Failed);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Adoption with a non-empty, unproven DB and an unreachable bucket
/// records nothing (no lineage is guessed) and never panics — the
/// first tick will refuse loudly instead.
#[test]
fn adoption_needs_a_listable_bucket() {
    let dir = std::env::temp_dir().join(format!("vw-sup-adpt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("db.sqlite3").to_string_lossy().into_owned();
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY)", [])
        .unwrap();
    drop(conn);
    let mut cfg = support::cfg();
    cfg.adopt = true;
    cfg.db_path = db_path;
    adopt_lineage(&cfg, || false);
    assert!(lineage::read(&cfg.state_dir, &cfg.sidecar_key()).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// RESTORE only fills an empty DB: it must not bless a non-empty
/// database, even with a listable bucket (the stale-DB shadow guard).
#[test]
fn restore_does_not_adopt_a_non_empty_database() {
    let dir = std::env::temp_dir().join(format!("vw-sup-noadpt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("db.sqlite3").to_string_lossy().into_owned();
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY)", [])
        .unwrap();
    drop(conn);
    let mut cfg = support::cfg();
    cfg.restore = true;
    cfg.db_path = db_path;
    adopt_lineage(&cfg, || false);
    assert!(
        lineage::read(&cfg.state_dir, &cfg.sidecar_key()).is_none(),
        "restore must never adopt a non-empty database"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A candidate whose body stalls must stop at the restore budget, not
/// spend the full per-request timeout (or an integrity check) while the
/// boot waits.
#[test]
fn a_stalled_candidate_is_bounded_by_the_restore_budget() {
    use std::io::Write;

    let dir = std::env::temp_dir().join(format!("vw-sup-rbudget-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { continue };
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]);
            if request.contains("/manifest") {
                let body = b"v1\n1 sqlite-1.sqlite3 10\n";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes());
                let _ = sock.write_all(body);
            } else if request.contains("sqlite-1.sqlite3") {
                // Headers, one byte, a short stall, then another byte:
                // the client must notice the budget on the chunk after
                // the stall instead of waiting for the whole body.
                let _ = sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\
                          Connection: close\r\n\r\nx",
                );
                std::thread::sleep(std::time::Duration::from_millis(50));
                let _ = sock.write_all(b"y");
                std::thread::sleep(std::time::Duration::from_millis(500));
            } else {
                let _ = sock.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\
                          Connection: close\r\n\r\n",
                );
            }
        }
    });

    let sync = SyncConfig::new(
        "r2:vw-restore-budget".into(),
        "id".into(),
        "secret".into(),
        format!("http://{addr}"),
        Duration::from_secs(60),
    )
    .expect("valid test remote");
    let mut cfg = support::cfg_with_sync(sync);
    cfg.restore = true;
    cfg.db_path = dir.join("db.sqlite3").to_string_lossy().into_owned();
    let start = std::time::Instant::now();
    assert_eq!(
        restore_if_empty_with_budget(&cfg, || false, Duration::from_millis(20)),
        RestoreOutcome::Failed
    );
    assert!(
        start.elapsed() < Duration::from_millis(150),
        "the budget must end the stalled candidate between chunks"
    );
    assert!(
        !std::path::Path::new(&cfg.db_path).exists(),
        "no partial import may be published"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A missing newest object is a definitive invalid candidate: restore
/// must try the next older backup, not brick the boot. A transport
/// failure keeps the fail-closed behavior (see the test above).
#[test]
fn restore_falls_through_a_missing_newest_object() {
    use std::io::Write;

    let dir = std::env::temp_dir().join(format!("vw-sup-rmiss-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("source.sqlite3");
    let conn = rusqlite::Connection::open(&source).unwrap();
    conn.execute_batch("CREATE TABLE restored (v TEXT); INSERT INTO restored VALUES ('new');")
        .unwrap();
    drop(conn);
    let bytes = std::fs::read(&source).unwrap();
    let manifest = format!(
        "v1\n1 sqlite-1.sqlite3 {}\n2 sqlite-2.sqlite3 1\n",
        bytes.len()
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = bytes.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { continue };
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]);
            let path = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("");
            // Presigned URLs carry a query string; route on the path.
            let path = path.split('?').next().unwrap_or(path);
            let (status, body) = if path.ends_with("/manifest") {
                ("200 OK", manifest.clone().into_bytes())
            } else if path.ends_with("/sqlite-2.sqlite3") {
                ("404 Not Found", Vec::new())
            } else if path.ends_with("/sqlite-1.sqlite3") {
                ("200 OK", body.clone())
            } else {
                ("404 Not Found", Vec::new())
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes());
            let _ = sock.write_all(&body);
        }
    });

    let sync = SyncConfig::new(
        "r2:vw-restore-missing".into(),
        "id".into(),
        "secret".into(),
        format!("http://{addr}"),
        Duration::from_secs(60),
    )
    .expect("valid test remote");
    let mut cfg = support::cfg_with_sync(sync);
    cfg.restore = true;
    cfg.db_path = dir.join("live.sqlite3").to_string_lossy().into_owned();

    assert_eq!(restore_if_empty(&cfg, || false), RestoreOutcome::Ready);
    let live = rusqlite::Connection::open(&cfg.db_path).unwrap();
    let value: String = live
        .query_row("SELECT v FROM restored LIMIT 1", [], |row| row.get(0))
        .unwrap();
    assert_eq!(value, "new");
    // The fallback imported generation 1, but the bucket's continuity
    // point is generation 2. Recording the older generation would make
    // every later push refuse as "behind the bucket".
    assert!(
        matches!(
            lineage::read(&cfg.state_dir, &cfg.sidecar_key()),
            Some(lineage::Known::Generation(2))
        ),
        "a fallback restore records the bucket's latest generation, not the imported one"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A v2 manifest hash that does not match the downloaded bytes is a
/// definitive invalid candidate: restore tries the next older backup.
#[test]
fn restore_falls_through_a_hash_mismatch() {
    use std::io::Write;

    let dir = std::env::temp_dir().join(format!("vw-sup-rhash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("source.sqlite3");
    let conn = rusqlite::Connection::open(&source).unwrap();
    conn.execute_batch("CREATE TABLE restored (v TEXT); INSERT INTO restored VALUES ('new');")
        .unwrap();
    drop(conn);
    let bytes = std::fs::read(&source).unwrap();
    let good = crate::util::hash::sha256_bytes(&bytes);
    let bad = "0".repeat(64);
    let manifest = format!(
        "v2\n1 sqlite-1.sqlite3 {} {good}\n2 sqlite-2.sqlite3 {} {bad}\n",
        bytes.len(),
        bytes.len()
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = bytes.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { continue };
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]);
            let path = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("");
            let path = path.split('?').next().unwrap_or(path);
            let body = if path.ends_with("/manifest") {
                manifest.clone().into_bytes()
            } else if path.ends_with("/sqlite-2.sqlite3") || path.ends_with("/sqlite-1.sqlite3") {
                body.clone()
            } else {
                Vec::new()
            };
            let status = if body.is_empty() {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes());
            let _ = sock.write_all(&body);
        }
    });

    let sync = SyncConfig::new(
        "r2:vw-restore-hash".into(),
        "id".into(),
        "secret".into(),
        format!("http://{addr}"),
        Duration::from_secs(60),
    )
    .expect("valid test remote");
    let mut cfg = support::cfg_with_sync(sync);
    cfg.restore = true;
    cfg.db_path = dir.join("live.sqlite3").to_string_lossy().into_owned();

    assert_eq!(restore_if_empty(&cfg, || false), RestoreOutcome::Ready);
    let live = rusqlite::Connection::open(&cfg.db_path).unwrap();
    let value: String = live
        .query_row("SELECT v FROM restored LIMIT 1", [], |row| row.get(0))
        .unwrap();
    assert_eq!(value, "new");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An unreadable (corrupt) live DB cannot be proven empty: with restore
/// enabled the boot refuses rather than start the vault on it (the
/// documented fail-closed behavior).
#[test]
fn restore_refuses_an_undecidable_database() {
    let dir = std::env::temp_dir().join(format!("vw-sup-rund-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = support::cfg();
    cfg.restore = true;
    cfg.db_path = dir.join("db.sqlite3").to_string_lossy().into_owned();
    std::fs::write(&cfg.db_path, b"not a database").unwrap();
    assert_eq!(restore_if_empty(&cfg, || false), RestoreOutcome::Failed);
    let _ = std::fs::remove_dir_all(&dir);
}
