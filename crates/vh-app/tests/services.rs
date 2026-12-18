use vh_app::services::{
    tailscale_serve_clear_spec, tailscale_serve_spec, tailscale_serve_status_spec,
    tailscale_up_spec, tailscaled_spec, vaultwarden_spec,
};
use vh_app::supervise::Programs;
use vh_domain::config::{Settings, resolve};
use vh_domain::paths::Layout;
use vh_domain::process::{FsAccess, ProcessSpec};

fn settings(root: &std::path::Path, extra: &[(&str, &str)]) -> Settings {
    let mut pairs = vec![
        ("VH_TAILSCALE_AUTHKEY".to_string(), "tskey-test".to_string()),
        ("VH_TAILSCALE_SERVICE".to_string(), "svc:vault".to_string()),
    ];
    pairs.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    resolve(
        &pairs,
        &[],
        Layout::new(root.join("data"), root.join("state")),
    )
    .expect("config")
}

fn programs(root: &std::path::Path) -> Programs {
    Programs {
        tailscaled: root.join("bin/tailscaled").to_string_lossy().into_owned(),
        tailscale: root.join("bin/tailscale").to_string_lossy().into_owned(),
        vaultwarden: root.join("bin/vaultwarden").to_string_lossy().into_owned(),
    }
}

fn allowed(spec: &ProcessSpec, path: &std::path::Path, access: FsAccess) -> bool {
    spec.fs_allow
        .iter()
        .any(|rule| rule.path == path && rule.access == access)
}

fn path(spec: &ProcessSpec, p: &str, access: FsAccess) -> bool {
    allowed(spec, std::path::Path::new(p), access)
}

#[test]
fn vaultwarden_allowlist_covers_data_and_web_vault_but_not_state() {
    let root = std::path::Path::new("/tmp/vh-services-vault");
    let cfg = settings(root, &[]);
    let progs = programs(root);
    let spec = vaultwarden_spec(&cfg, &progs);
    assert!(allowed(&spec, &root.join("data"), FsAccess::ReadWrite));
    assert!(path(&spec, "/web-vault", FsAccess::ReadOnly));
    assert!(allowed(
        &spec,
        &root.join("bin/vaultwarden"),
        FsAccess::ReadOnly
    ));
    assert!(
        spec.fs_allow
            .iter()
            .all(|rule| !rule.path.starts_with(root.join("state"))
                && rule.path != std::path::Path::new("/state")),
        "vault must not see /state"
    );
}

#[test]
fn tailscale_allowlists_cover_node_and_only_the_staged_authkey_file() {
    let root = std::path::Path::new("/tmp/vh-services-tailscale");
    let local = Layout::new(root.join("data"), root.join("state"));
    let cfg = settings(root, &[]);
    let progs = programs(root);
    let node = local.node_dir();
    let tsd = tailscaled_spec(&cfg, &progs);
    assert!(allowed(&tsd, &node, FsAccess::ReadWrite));
    assert!(
        tsd.fs_allow
            .iter()
            .all(|rule| rule.path != local.control_dir())
    );

    let key = local.staging_dir().join("ts-authkey-1");
    let up = tailscale_up_spec(&cfg, &progs, Some(&key));
    assert!(allowed(&up, &key, FsAccess::ReadOnly));
    assert!(
        up.fs_allow
            .iter()
            .all(|rule| rule.path != local.control_dir() && rule.path != local.staging_dir())
    );

    let serve = tailscale_serve_spec(&cfg, &progs);
    let clear = tailscale_serve_clear_spec(&cfg, &progs).expect("service clear spec");
    let status =
        tailscale_serve_status_spec(&cfg, &progs, local.staging_dir().join("serve-status-1"));
    for spec in [serve, clear, status] {
        assert!(allowed(&spec, &node, FsAccess::ReadWrite));
        assert!(
            spec.fs_allow
                .iter()
                .all(|rule| rule.path != local.control_dir())
        );
    }
}

#[test]
fn every_spec_has_an_explicit_allowlist_and_never_root() {
    let root = std::path::Path::new("/tmp/vh-services-all");
    let local = Layout::new(root.join("data"), root.join("state"));
    let cfg = settings(root, &[]);
    let progs = programs(root);
    let key = local.staging_dir().join("ts-authkey-1");
    for spec in [
        tailscaled_spec(&cfg, &progs),
        tailscale_up_spec(&cfg, &progs, Some(&key)),
        tailscale_up_spec(&cfg, &progs, None),
        tailscale_serve_spec(&cfg, &progs),
        tailscale_serve_clear_spec(&cfg, &progs).expect("clear"),
        tailscale_serve_status_spec(&cfg, &progs, local.staging_dir().join("status")),
        vaultwarden_spec(&cfg, &progs),
    ] {
        assert!(
            !spec.fs_allow.is_empty(),
            "{} needs an allowlist",
            spec.program
        );
        assert!(
            spec.fs_allow
                .iter()
                .all(|rule| rule.path != std::path::Path::new("/")
                    && rule.path != std::path::Path::new("/proc")),
            "{} must not allow / or /proc",
            spec.program
        );
    }
}

#[test]
fn legacy_uid_mode_keys_are_unknown_configuration() {
    let layout = Layout::new("/tmp/vh-services-uid/data", "/tmp/vh-services-uid/state");
    for key in ["VH_SINGLE_UID", "VH_TAILSCALE_USERSPACE"] {
        let pairs = vec![
            ("VH_TAILSCALE_AUTHKEY".to_string(), "k".to_string()),
            (key.to_string(), "true".to_string()),
        ];
        let errs = resolve(&pairs, &[], layout.clone()).expect_err(key);
        assert!(errs.iter().any(|e| e.key() == key), "{errs:?}");
    }
}

#[test]
fn allowlists_use_exact_device_files_and_merge_baseline_env() {
    let root = std::path::Path::new("/tmp/vh-services-dev");
    let cfg = settings(root, &[]);
    let progs = programs(root);
    let spec = vaultwarden_spec(&cfg, &progs);
    assert!(
        spec.fs_allow
            .iter()
            .all(|rule| rule.path != std::path::Path::new("/dev")),
        "broad /dev allow must be gone"
    );
    for dev in ["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"] {
        assert!(
            spec.fs_allow
                .iter()
                .any(|rule| rule.path == std::path::Path::new(dev)
                    && rule.access == FsAccess::ReadWrite),
            "missing device allow {dev}"
        );
    }
    let env: std::collections::BTreeMap<_, _> = spec
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(env.get("TZ"), Some(&"UTC"));
    assert_eq!(env.get("SIGNUPS_ALLOWED"), Some(&"true"));
}

#[test]
fn abi8_fallback_marks_every_child_and_only_forbids_unix_sockets_in_vaultwarden() {
    let root = std::path::Path::new("/tmp/vh-services-abi8");
    let cfg = settings(root, &[("VH_LANDLOCK_ABI8_FALLBACK", "true")]);
    let progs = programs(root);
    let vw = vaultwarden_spec(&cfg, &progs);
    assert!(vw.landlock_abi8_fallback);
    assert!(vw.deny_unix_sockets);
    for spec in [
        tailscaled_spec(&cfg, &progs),
        tailscale_up_spec(&cfg, &progs, None),
        tailscale_serve_spec(&cfg, &progs),
        tailscale_serve_clear_spec(&cfg, &progs).expect("clear"),
        tailscale_serve_status_spec(&cfg, &progs, root.join("status")),
    ] {
        assert!(spec.landlock_abi8_fallback);
        assert!(!spec.deny_unix_sockets);
    }
    let default = settings(root, &[]);
    let vw = vaultwarden_spec(&default, &progs);
    assert!(!vw.landlock_abi8_fallback);
    assert!(!vw.deny_unix_sockets);
}
