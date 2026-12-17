use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use vh_domain::time::Clock;
use vh_platform::clock::SystemClock;
use vh_platform::fs::{ensure_dir, read_capped, write_atomic};
use vh_platform::hash::{sha256_bytes, sha256_file};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-platform-{}-{}-{}",
        name,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn system_clock_reports_a_plausible_unix_time() {
    let now = SystemClock.now().as_unix();
    assert!(now > 1_600_000_000, "now={now}");
}

#[test]
fn sha256_matches_the_standard_vector_and_streams_files() {
    assert_eq!(
        sha256_bytes(b"abc").unwrap().as_str(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let dir = scratch("hash");
    let path = dir.join("data");
    std::fs::write(&path, b"abc").unwrap();
    assert_eq!(
        sha256_file(&path, 16).unwrap(),
        sha256_bytes(b"abc").unwrap()
    );
    assert!(sha256_file(&path, 2).is_err(), "must enforce byte cap");
    assert!(sha256_file(&dir.join("missing"), 16).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_atomic_sets_exact_mode_and_overwrites_completely() {
    let dir = scratch("write");
    let path = dir.join("sidecar");
    write_atomic(&path, b"first", 0o600).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"first");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
    write_atomic(&path, b"second-longer", 0o600).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"second-longer");
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(leftovers, vec!["sidecar".to_string()]);
    assert!(
        write_atomic(&dir, b"x", 0o600).is_err(),
        "directory target must fail"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn read_capped_rejects_oversize_missing_and_symlinks() {
    let dir = scratch("read");
    let path = dir.join("file");
    std::fs::write(&path, b"12345").unwrap();
    assert_eq!(read_capped(&path, 5).unwrap(), b"12345");
    assert!(read_capped(&path, 4).is_err());
    assert!(read_capped(&dir.join("missing"), 10).is_err());
    let link = dir.join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(read_capped(&link, 10).is_err(), "symlink must be refused");
    let fifo = dir.join("fifo");
    let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { nix::libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    assert!(
        read_capped(&fifo, 10).is_err(),
        "FIFO must be refused without blocking"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ensure_dir_creates_tree_with_exact_mode() {
    let dir = scratch("dir");
    let nested = dir.join("a").join("b");
    ensure_dir(&nested, 0o700).unwrap();
    let mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o700);
    ensure_dir(&nested, 0o700).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
