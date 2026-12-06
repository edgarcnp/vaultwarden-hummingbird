//! Durable-set policy, scan, and partial-sweep tests.

use super::*;

#[test]
fn only_user_data_can_be_tombstoned() {
    use super::is_deletable;

    for rel in [
        "attachments/u",
        "attachments/sub/u",
        "sends/u",
        "config.json",
    ] {
        assert!(is_deletable(rel), "{rel} is user data");
    }
    for rel in [
        "tailscaled.state",
        "sub/node.state",
        "rsa_key",
        "rsa_key.pem",
        "certs/a.crt",
        "certs/sub/a.crt",
    ] {
        assert!(!is_deletable(rel), "{rel} is identity/cert material");
    }
}

#[test]
fn synced_set_is_enforced_in_both_directions() {
    let synced = |rel: &str| is_synced_file(rel, None);
    assert!(synced("tailscaled.state"));
    assert!(synced("config.json"));
    assert!(synced("rsa_key"));
    assert!(synced("rsa_key.foo.bar"));
    assert!(synced("certs/key.crt"));
    assert!(synced("certs/sub/key.crt"));
    assert!(synced("attachments/8f14e45f-uuid"));
    assert!(synced("attachments/sub/uuid"));
    assert!(synced("sends/uuid"));
    assert!(synced("sends/sub/uuid"));
    // A user file ending `.part` is user data and must sync. Only the
    // supervisor's own temp suffix is excluded.
    assert!(synced("attachments/8f14e45f-uuid.part"));
    assert!(synced("certs/key.crt.part"));
    assert!(synced("sends/uuid.part"));
    assert!(!synced("attachments/8f14e45f-uuid.vw-part"));
    // A safe `..` inside a name is a name; traversal components are not.
    assert!(synced("attachments/foo..bar"));
    assert!(!synced("attachments/foo/../bar"));
    assert!(!synced("attachments/./bar"));
    assert!(!synced("attachments/bar/"));
    assert!(!synced("attachments/bar "));
    assert!(!synced(" attachments/bar"));
    assert!(!synced("attachments//bar"));
    // everything else is outside the set
    assert!(!synced("db.sqlite3"));
    assert!(!synced("certs"));
    assert!(!synced("attachments"));
    assert!(!synced("sends"));
    assert!(!synced("icon_cache/x"));
    assert!(!synced("db-backups/x"));
    assert!(!synced("tailscaled.state.bak"));
    // control characters would corrupt the line-oriented manifest/cache
    assert!(!synced("attachments/bad\nname"));
    assert!(!synced("attachments/bad\tname"));
    // a directory-shaped key is not a file
    assert!(!synced("attachments/"));
    assert!(!synced("certs/"));
    // traversal and absolute paths never pass, in any position
    assert!(!synced("../tailscaled.state"));
    assert!(!synced("certs/../../etc/passwd"));
    assert!(!synced("attachments/../../etc/passwd"));
    assert!(!synced("/etc/passwd"));
    // a custom configured state file is inside the set (and only then);
    // it must be a direct child, matching the config invariant.
    assert!(is_synced_file("node.state", Some("node.state")));
    assert!(!is_synced_file("sub/x.state", Some("sub/x.state")));
    assert!(!is_synced_file("node.state", None));
    assert!(!is_synced_file("other.state", Some("node.state")));
    // A bucket key deeper than the scan can walk is not accepted: a pull
    // must not create a tree that makes the next push refuse.
    assert!(synced(&format!(
        "attachments/{}file",
        "d/".repeat(MAX_SCAN_DEPTH)
    )));
    assert!(!synced(&format!(
        "attachments/{}file",
        "d/".repeat(MAX_SCAN_DEPTH + 1)
    )));
}

/// The push filter only treats regular files as synced files; a
/// directory named `rsa_key` in /data would not be uploaded.
#[test]
fn local_enumeration_walks_files_and_skips_directories() {
    let dir = std::env::temp_dir().join(format!("vw-sup-sync-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("tailscale/certs/sub")).unwrap();
    std::fs::create_dir_all(dir.join("attachments")).unwrap();
    std::fs::create_dir_all(dir.join("sends/sub")).unwrap();
    std::fs::write(dir.join("tailscale/tailscaled.state"), b"x").unwrap();
    std::fs::create_dir(dir.join("rsa_key")).unwrap(); // a directory!
    std::fs::write(dir.join("tailscale/certs/example.com.crt"), b"x").unwrap();
    std::fs::write(dir.join("tailscale/certs/sub/deep.crt"), b"x").unwrap();
    std::fs::write(dir.join("attachments/uuid-1"), b"x").unwrap();
    std::fs::write(dir.join("attachments/uuid-1.part"), b"x").unwrap();
    std::fs::write(dir.join("sends/sub/uuid-2"), b"x").unwrap();
    std::fs::write(dir.join("db.sqlite3"), b"x").unwrap();
    // The anchored scan covers the same tree the push will use.
    let roots = Roots::one(&dir);
    let found = local_synced_files(&roots, None, &|| false).expect("scan");
    assert_eq!(
        found,
        vec![
            "attachments/uuid-1",
            "attachments/uuid-1.part",
            "certs/example.com.crt",
            "certs/sub/deep.crt",
            "sends/sub/uuid-2",
            "tailscaled.state",
        ]
    );
    assert!(found.iter().all(|f| is_synced_file(f, None)));
    assert!(!is_synced_file("db.sqlite3", None));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The push enumeration covers both volumes: identity files, rsa_key*,
/// and the trees; user `.part` files are included, supervisor temps are not.
#[test]
fn local_enumeration_covers_identity_keys_and_trees() {
    let base = std::env::temp_dir().join(format!("vw-sup-syncroot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let roots = Roots {
        data: base.join("data"),
        state: base.join("state"),
    };
    for root in [&roots.data, &roots.state] {
        std::fs::create_dir_all(root).unwrap();
    }
    std::fs::create_dir_all(roots.state.join("tailscale/certs")).unwrap();
    std::fs::create_dir_all(roots.data.join("attachments")).unwrap();
    std::fs::write(roots.state.join("tailscale/tailscaled.state"), b"x").unwrap();
    std::fs::write(roots.state.join("tailscale/certs/c.crt"), b"x").unwrap();
    std::fs::write(roots.data.join("config.json"), b"{}").unwrap();
    std::fs::write(roots.data.join("rsa_key.pem"), b"x").unwrap();
    std::fs::write(roots.data.join("rsa_key.pub.pem"), b"x").unwrap();
    std::fs::write(roots.data.join("attachments/u1"), b"x").unwrap();
    std::fs::write(roots.data.join("attachments/u1.part"), b"x").unwrap();
    std::fs::write(roots.data.join("db.sqlite3"), b"x").unwrap();
    assert_eq!(
        local_synced_files(&roots, None, &|| false).expect("scan"),
        vec![
            "attachments/u1",
            "attachments/u1.part",
            "certs/c.crt",
            "config.json",
            "rsa_key.pem",
            "rsa_key.pub.pem",
            "tailscaled.state",
        ]
    );
    // a configured custom state file rides along from /state
    std::fs::write(roots.state.join("tailscale/node.state"), b"x").unwrap();
    let files = local_synced_files(&roots, Some("node.state"), &|| false).expect("scan");
    assert!(files.contains(&"node.state".to_string()), "{files:?}");
    // the vault's copy of the same name is not the identity
    std::fs::write(roots.data.join("node.state"), b"x").unwrap();
    let files = local_synced_files(&roots, Some("node.state"), &|| false).expect("scan");
    assert_eq!(
        files.iter().filter(|f| *f == "node.state").count(),
        1,
        "{files:?}"
    );
    let _ = std::fs::remove_dir_all(&base);
}

/// Identity, certs, and vault data are all downloaded supervisor-owned
/// and group-writable: tailscaled and the vault reach their own files
/// through their groups, never through world access.
#[test]
fn downloaded_files_are_group_writable() {
    let roots = Roots {
        data: PathBuf::from("/data"),
        state: PathBuf::from("/state"),
    };
    assert_eq!(DOWNLOAD_MODE, 0o660);
    assert_eq!(
        roots.local("tailscaled.state", None),
        PathBuf::from("/state/tailscale/tailscaled.state")
    );
    assert_eq!(
        roots.local("certs/c.pem", None),
        PathBuf::from("/state/tailscale/certs/c.pem")
    );
    assert_eq!(
        roots.local("node.state", Some("node.state")),
        PathBuf::from("/state/tailscale/node.state")
    );
    assert_eq!(
        roots.local("rsa_key.pem", None),
        PathBuf::from("/data/rsa_key.pem")
    );
    assert_eq!(
        roots.local("attachments/u", None),
        PathBuf::from("/data/attachments/u")
    );
}

/// Stale `.vw-part` leftovers are removed at boot, flat at the root and
/// recursively under every tree; real files, including user `.part`
/// files, survive.
#[test]
fn stale_partials_are_cleared() {
    let root = std::env::temp_dir().join(format!("vw-sup-parts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments/sub")).unwrap();
    std::fs::write(root.join("attachments/user.part"), b"x").unwrap();
    std::fs::create_dir_all(root.join("tailscale/certs")).unwrap();
    std::fs::write(root.join("rsa_key.vw-part"), b"x").unwrap();
    std::fs::write(root.join("attachments/u.vw-part"), b"x").unwrap();
    std::fs::write(root.join("attachments/sub/v.vw-part"), b"x").unwrap();
    std::fs::write(root.join("tailscale/certs/keep.crt"), b"x").unwrap();
    let roots = Roots::one(&root);
    assert_eq!(clear_partials(&roots, None), 3);
    assert!(!root.join("rsa_key.vw-part").exists());
    assert!(root.join("attachments/user.part").exists());
    assert!(!root.join("attachments/u.vw-part").exists());
    assert!(!root.join("attachments/sub/v.vw-part").exists());
    assert!(root.join("tailscale/certs/keep.crt").exists());
    assert_eq!(clear_partials(&roots, None), 0);
    let _ = std::fs::remove_dir_all(&root);
}

/// A FIFO at a temp name is a crafted open-block; the sweep unlinks it
/// like any other stale partial.
#[test]
fn a_fifo_partial_is_cleared() {
    let root = std::env::temp_dir().join(format!("vw-sup-fifo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    let fifo = root.join("attachments/bad.vw-part");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    let roots = Roots::one(&root);
    assert_eq!(clear_partials(&roots, None), 1);
    assert!(!fifo.exists());
    let _ = std::fs::remove_dir_all(&root);
}

/// A symlink is not a sync source and is never walked. Removing a
/// `.vw-part` symlink removes the link, not the file it points at.
#[test]
fn symlinks_are_skipped_and_partial_links_do_not_touch_their_target() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!("vw-sup-symlink-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    let outside = root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let secret = outside.join("secret");
    std::fs::write(&secret, b"do-not-touch").unwrap();

    symlink(&secret, root.join("attachments/alias")).unwrap();
    symlink(&outside, root.join("attachments/alias-dir")).unwrap();
    symlink(&secret, root.join("attachments/stale.vw-part")).unwrap();

    let roots = Roots::one(&root);
    let files = local_synced_files(&roots, None, &|| false).expect("scan");
    assert!(files.is_empty(), "symlinks are not synced: {files:?}");
    assert!(clear_partials(&roots, None) >= 1);
    assert_eq!(std::fs::read(&secret).unwrap(), b"do-not-touch");
    assert!(!root.join("attachments/stale.vw-part").exists());
    let _ = std::fs::remove_dir_all(&root);
}

/// A symlinked tree root is a failed scan, not a walk into the target:
/// the vault can replace `/data/attachments` with a link to `/state`, and
/// its files must never be uploaded under the attachment namespace.
#[test]
fn a_symlinked_tree_root_is_a_failed_scan() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!("vw-sup-treelink-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("outside")).unwrap();
    std::fs::write(root.join("outside/secret"), b"secret").unwrap();
    symlink(root.join("outside"), root.join("attachments")).unwrap();

    let roots = Roots::one(&root);
    let err = local_synced_files(&roots, None, &|| false)
        .expect_err("a symlinked tree root must fail the scan");
    assert!(matches!(err, ScanError::Io { .. }), "{err:?}");
    clear_partials(&roots, None);
    assert!(
        root.join("outside/secret").exists(),
        "the symlink target must survive cleanup"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A tree that exists but cannot be read is a failed scan. The push then
/// refuses instead of treating the missing entries as deletions.
#[test]
fn an_unreadable_tree_is_a_failed_scan() {
    use std::os::unix::fs::PermissionsExt;

    if nix::unistd::geteuid().is_root() {
        return; // root ignores the permission bits
    }
    let root = std::env::temp_dir().join(format!("vw-sup-unreadable-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments/locked")).unwrap();
    std::fs::write(root.join("attachments/locked/file"), b"x").unwrap();
    std::fs::set_permissions(
        root.join("attachments/locked"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();

    let roots = Roots::one(&root);
    let err = local_synced_files(&roots, None, &|| false)
        .expect_err("an unreadable tree must fail the scan");
    assert!(matches!(err, ScanError::Io { .. }), "{err:?}");
    std::fs::set_permissions(
        root.join("attachments/locked"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_aborted_scan_fails() {
    let root = std::env::temp_dir().join(format!("vw-sup-abortscan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("attachments")).unwrap();
    std::fs::write(root.join("attachments/u"), b"x").unwrap();
    let roots = Roots::one(&root);
    let err = local_synced_files(&roots, None, &|| true).expect_err("an aborted scan must fail");
    assert!(matches!(err, ScanError::Aborted), "{err:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_tree_deeper_than_the_limit_is_a_failed_scan() {
    let root = std::env::temp_dir().join(format!("vw-sup-deep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut deep = root.join("attachments");
    for _ in 0..40 {
        deep.push("d");
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("file"), b"x").unwrap();
    let err = local_synced_files(&Roots::one(&root), None, &|| false)
        .expect_err("a deeply nested tree must fail the scan");
    assert!(matches!(err, ScanError::TooDeep(_)), "{err:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_custom_state_partial_is_cleaned() {
    let root = std::env::temp_dir().join(format!("vw-sup-statepart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("node.state.vw-part"), b"partial").unwrap();
    assert_eq!(clear_partials(&Roots::one(&root), Some("node.state")), 1);
    assert!(!root.join("node.state.vw-part").exists());
    let _ = std::fs::remove_dir_all(&root);
}
