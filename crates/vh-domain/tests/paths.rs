use std::path::{Path, PathBuf};
use vh_domain::paths::{DurableClass, Layout, RelativePath, local_path, logical_path_from_local};

fn rel(s: &str) -> RelativePath {
    RelativePath::parse(s).expect("valid relative path")
}

#[test]
fn relative_path_accepts_plain_nested_paths() {
    for s in [
        "node/state",
        "vault/attachments/a/b.png",
        "vault/rsa_key.pem",
    ] {
        assert_eq!(rel(s).as_str(), s);
    }
}

#[test]
fn relative_path_rejects_unsafe_or_malformed_values() {
    for bad in [
        "",
        "/node/state",
        "node/state/",
        "node//state",
        "node/./state",
        "node/../state",
        "..",
        "node\\state",
        "node/ state",
        "node/state ",
        "node/\nstate",
        "node/sta\u{0}te",
        &"a/".repeat(70),
    ] {
        assert!(RelativePath::parse(bad).is_err(), "must reject {bad:?}");
    }
}

#[test]
fn container_layout_is_fixed() {
    let l = Layout::container();
    assert_eq!(l.data_root(), Path::new("/data"));
    assert_eq!(l.state_root(), Path::new("/state"));
    assert_eq!(l.node_dir(), Path::new("/state/node"));
    assert_eq!(
        l.node_state_file(),
        Path::new("/state/node/tailscaled.state")
    );
    assert_eq!(l.node_socket(), Path::new("/state/node/tailscaled.sock"));
    assert_eq!(l.node_cert_dir(), Path::new("/state/node/certs"));
    assert_eq!(l.control_dir(), Path::new("/state/control"));
    assert_eq!(l.sidecars_dir(), Path::new("/state/control/sidecars"));
    assert_eq!(l.staging_dir(), Path::new("/state/control/staging"));
    assert_eq!(l.db_path(), Path::new("/data/db.sqlite3"));
}

#[test]
fn nested_layout_still_maps_node_state_paths() {
    let l = Layout::new(
        PathBuf::from("/tmp/x/data"),
        PathBuf::from("/tmp/x/data/state"),
    );
    assert_eq!(
        logical_path_from_local(&l, &l.node_state_file()),
        Some(rel("node/state"))
    );
    assert_eq!(
        logical_path_from_local(&l, &l.node_cert_dir().join("a")),
        Some(rel("node/certs/a"))
    );
}

#[test]
fn test_layout_roots_are_independent() {
    let l = Layout::new(PathBuf::from("/tmp/x/data"), PathBuf::from("/tmp/x/state"));
    assert_eq!(
        l.node_state_file(),
        Path::new("/tmp/x/state/node/tailscaled.state")
    );
    assert_eq!(l.db_path(), Path::new("/tmp/x/data/db.sqlite3"));
}

#[test]
fn logical_allowlist_maps_to_layout_paths() {
    let l = Layout::container();
    let cases: &[(&str, &str)] = &[
        ("node/state", "/state/node/tailscaled.state"),
        ("node/certs/acme.json", "/state/node/certs/acme.json"),
        ("vault/config.json", "/data/config.json"),
        ("vault/rsa_key.pem", "/data/rsa_key.pem"),
        ("vault/rsa_key.pub.pem", "/data/rsa_key.pub.pem"),
        ("vault/attachments/u/a.bin", "/data/attachments/u/a.bin"),
        ("vault/sends/s1", "/data/sends/s1"),
    ];
    for (logical, expected) in cases {
        assert_eq!(
            local_path(&l, &rel(logical)).as_deref(),
            Some(Path::new(expected)),
            "{logical}"
        );
    }
}

#[test]
fn logical_allowlist_rejects_everything_else() {
    let l = Layout::container();
    for bad in [
        "node/socket",
        "node/other",
        "node/certs",
        "node/certs/",
        "vault/db.sqlite3",
        "vault/secret.txt",
        "vault/attachments",
        "vault/sends",
        "vault/rsa_key/child",
        "other/state",
    ] {
        let r = RelativePath::parse(bad);
        if let Ok(r) = r {
            assert!(
                local_path(&l, &r).is_none(),
                "{bad} must not map to a local path"
            );
        }
    }
}

#[test]
fn local_paths_round_trip_to_logical_paths() {
    let l = Layout::container();
    let cases: &[(&str, &str)] = &[
        ("node/state", "/state/node/tailscaled.state"),
        ("node/certs/a/b", "/state/node/certs/a/b"),
        ("vault/config.json", "/data/config.json"),
        ("vault/rsa_key.pem", "/data/rsa_key.pem"),
        ("vault/attachments/x/y", "/data/attachments/x/y"),
        ("vault/sends/z", "/data/sends/z"),
    ];
    for (logical, local) in cases {
        let found = logical_path_from_local(&l, Path::new(local)).expect("logical");
        assert_eq!(found, rel(logical));
    }
    for foreign in [
        "/data/db.sqlite3",
        "/data/rsa_key/sub",
        "/data/other",
        "/state/control/sidecars/x",
        "/state/node/tailscaled.sock",
        "/elsewhere/vault/config.json",
    ] {
        assert!(
            logical_path_from_local(&l, Path::new(foreign)).is_none(),
            "{foreign}"
        );
    }
}

#[test]
fn durability_classes_and_deletability_are_consistent() {
    assert!(local_path(&Layout::container(), &rel("node/state")).is_some());
    assert!(local_path(&Layout::container(), &rel("vault/config.json")).is_some());
    let l = Layout::container();
    macro_rules! class {
        ($p:expr) => {
            vh_domain::paths::durable_class(&l, &rel($p))
        };
    }
    assert_eq!(class!("node/state"), Some(DurableClass::Critical));
    assert_eq!(class!("node/certs/acme.json"), Some(DurableClass::Critical));
    assert_eq!(class!("vault/rsa_key.pem"), Some(DurableClass::Critical));
    assert_eq!(class!("vault/config.json"), Some(DurableClass::Critical));
    assert_eq!(class!("vault/attachments/a"), Some(DurableClass::Bulk));
    assert_eq!(class!("vault/sends/s"), Some(DurableClass::Bulk));
    assert_eq!(class!("vault/db.sqlite3"), None);
}

#[test]
fn deletable_paths_require_a_child_below_the_class_directory() {
    use vh_domain::paths::{is_allowed, is_deletable_relative};
    for bad in ["vault/attachments", "vault/sends"] {
        let r = rel(bad);
        assert!(!is_allowed(&r), "{bad} must not be allowed");
        assert!(!is_deletable_relative(&r), "{bad} must not be deletable");
    }
    for good in ["vault/attachments/a", "vault/sends/s"] {
        let r = rel(good);
        assert!(is_allowed(&r));
        assert!(is_deletable_relative(&r));
    }
}
