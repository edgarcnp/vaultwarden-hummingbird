use std::time::Duration;
use wh_domain::config::{
    ConfigError, Kind, NodeStateMode, SCHEMA, Settings, parse_env_file, resolve,
};
use wh_domain::paths::Layout;

fn layout() -> Layout {
    Layout::new("/tmp/wh-cfg/data", "/tmp/wh-cfg/state")
}

fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn ok(env_pairs: &[(&str, &str)], file_pairs: &[(&str, &str)]) -> Settings {
    resolve(&env(env_pairs), &env(file_pairs), layout()).expect("valid config")
}

fn errs(env_pairs: &[(&str, &str)], file_pairs: &[(&str, &str)]) -> Vec<ConfigError> {
    resolve(&env(env_pairs), &env(file_pairs), layout()).expect_err("invalid config")
}

fn full_s3() -> Vec<(&'static str, &'static str)> {
    vec![
        ("WH_S3_ENDPOINT", "https://s3.example.test"),
        ("WH_S3_BUCKET", "vault-bucket"),
        ("WH_S3_ACCESS_KEY", "AKIATEST"),
        ("WH_S3_SECRET_KEY", "secret-test-key"),
    ]
}

fn with_s3(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut v = full_s3();
    v.extend_from_slice(extra);
    v
}

#[test]
fn schema_is_unique_sorted_and_complete_shape() {
    let mut names: Vec<&str> = SCHEMA.iter().map(|k| k.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), SCHEMA.len(), "duplicate schema key");
    let mut original: Vec<&str> = SCHEMA.iter().map(|k| k.name).collect();
    original.sort_unstable();
    assert_eq!(original, names, "schema should stay sorted");
    for def in SCHEMA {
        assert!(!def.summary.is_empty(), "{} needs a summary", def.name);
        assert!(def.name.starts_with("WH_"), "{}", def.name);
        assert!(
            matches!(
                def.kind,
                Kind::Bool
                    | Kind::Port
                    | Kind::Seconds { .. }
                    | Kind::Count { .. }
                    | Kind::Text
                    | Kind::Hostname
                    | Kind::Endpoint
                    | Kind::Bucket
                    | Kind::Prefix
                    | Kind::Choice(_)
                    | Kind::ContainedPath
                    | Kind::Service
            ),
            "{}",
            def.name
        );
    }
    assert!(SCHEMA.iter().any(|k| k.name == "WH_SINGLE_UID"));
    assert!(SCHEMA.iter().any(|k| k.name == "WH_S3_ENDPOINT"));
}

#[test]
fn env_file_parser_is_strict_and_literal() {
    let text = "\n# comment\n  WH_GATE_PORT = 9090  \nVAULTWARDEN_SIGNUPS_ALLOWED=false\nVAULTWARDEN_ADMIN_TOKEN=abc#def\n\nEMPTY=\n";
    let parsed = parse_env_file(text).expect("parse");
    assert_eq!(
        parsed,
        vec![
            ("WH_GATE_PORT".to_string(), "9090".to_string()),
            (
                "VAULTWARDEN_SIGNUPS_ALLOWED".to_string(),
                "false".to_string()
            ),
            ("VAULTWARDEN_ADMIN_TOKEN".to_string(), "abc#def".to_string()),
            ("EMPTY".to_string(), String::new()),
        ]
    );
}

#[test]
fn env_file_parser_rejects_malformed_lines_duplicates_and_control_chars() {
    for bad in [
        "WH_GATE_PORT\n",
        "=value\n",
        "WH_GATE_PORT=a\nWH_GATE_PORT=b\n",
        "WH_GATE_PORT=a\0b\n",
        "bad key=value\n",
    ] {
        assert!(parse_env_file(bad).is_err(), "must reject {bad:?}");
    }
    let errors = parse_env_file("ok=1\nmissing-equals\n")
        .err()
        .expect("error");
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].line, 2);
}

#[test]
fn defaults_apply_when_nothing_is_configured() {
    let s = ok(&[], &[]);
    assert_eq!(s.layout(), &layout());
    assert_eq!(s.gate_port(), 8080);
    assert_eq!(s.vault_port(), 8081);
    assert!(!s.single_uid());
    let ts = s.tailscale();
    assert!(ts.authkey().is_none());
    assert_eq!(ts.hostname(), "vaultwarden-hummingbird");
    assert!(ts.serve());
    assert!(ts.service().is_none());
    assert!(ts.userspace());
    assert_eq!(ts.state(), NodeStateMode::File);
    assert!(s.s3().is_none());
    assert!(s.sync_interval().is_none());
    let b = s.backup();
    assert!(!b.enabled());
    assert_eq!(b.interval(), Duration::from_secs(21_600));
    assert_eq!(b.keep(), 3);
    assert!(!b.restore());
    assert!(!b.adopt());
    assert_eq!(b.db_path(), layout().db_path());
    assert!(s.vault_env().is_empty());
}

#[test]
fn precedence_is_env_then_file_then_default() {
    let s = ok(
        &[("WH_GATE_PORT", "9090")],
        &[
            ("WH_GATE_PORT", "7000"),
            ("WH_TAILSCALE_HOSTNAME", "vault-node"),
        ],
    );
    assert_eq!(s.gate_port(), 9090);
    assert_eq!(s.vault_port(), 9091);
    assert_eq!(s.tailscale().hostname(), "vault-node");
    let s = ok(&[("WH_GATE_PORT", "")], &[("WH_GATE_PORT", "7000")]);
    assert_eq!(s.gate_port(), 7000);
}

#[test]
fn invalid_values_are_collected_without_echoing_secrets() {
    let errors = errs(
        &[
            ("WH_GATE_PORT", "not-a-port"),
            ("WH_TAILSCALE_AUTHKEY", "tskey-supersecret"),
            ("WH_TAILSCALE_SERVE", "definitely"),
            ("WH_UNKNOWN_THING", "x"),
        ],
        &[("BARE_KEY", "v")],
    );
    let text = errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    for key in [
        "WH_GATE_PORT",
        "WH_TAILSCALE_SERVE",
        "WH_UNKNOWN_THING",
        "BARE_KEY",
    ] {
        assert!(text.contains(key), "missing {key} in {text}");
    }
    assert!(!text.contains("tskey-supersecret"), "secret leaked: {text}");
}

#[test]
fn secret_settings_are_redacted_in_debug() {
    let s = ok(
        &[
            ("WH_TAILSCALE_AUTHKEY", "tskey-secret-value"),
            ("WH_S3_ENDPOINT", "https://s3.example.test"),
            ("WH_S3_BUCKET", "vault-bucket"),
            ("WH_S3_ACCESS_KEY", "AKIAACCESS"),
            ("WH_S3_SECRET_KEY", "super-secret-key"),
        ],
        &[],
    );
    let dbg = format!("{s:?}");
    for secret in ["tskey-secret-value", "super-secret-key", "AKIAACCESS"] {
        assert!(!dbg.contains(secret), "secret leaked in Debug: {dbg}");
    }
}

#[test]
fn vault_port_derives_and_explicit_values_are_checked() {
    let s = ok(&[("WH_GATE_PORT", "9000")], &[]);
    assert_eq!(s.vault_port(), 9001);
    let s = ok(&[("WH_GATE_PORT", "9000"), ("WH_VAULT_PORT", "10000")], &[]);
    assert_eq!(s.vault_port(), 10000);
    let e = errs(&[("WH_GATE_PORT", "65535")], &[]);
    assert!(
        e.iter()
            .any(|x| x.key() == "WH_GATE_PORT" || x.key() == "WH_VAULT_PORT")
    );
    let e = errs(&[("WH_GATE_PORT", "9000"), ("WH_VAULT_PORT", "9000")], &[]);
    assert!(e.iter().any(|x| x.key() == "WH_VAULT_PORT"));
    let e = errs(&[("WH_VAULT_PORT", "0")], &[]);
    assert!(e.iter().any(|x| x.key() == "WH_VAULT_PORT"));
    let e = errs(&[("WH_GATE_PORT", "0")], &[]);
    assert!(e.iter().any(|x| x.key() == "WH_GATE_PORT"));
}

#[test]
fn tailscale_settings_validate_names_and_values() {
    let s = ok(
        &[
            ("WH_TAILSCALE_HOSTNAME", "vault-01"),
            ("WH_TAILSCALE_SERVICE", "svc:vault"),
            ("WH_TAILSCALE_STATE", "memory"),
            ("WH_TAILSCALE_SERVE", "false"),
        ],
        &[],
    );
    assert_eq!(s.tailscale().hostname(), "vault-01");
    assert_eq!(s.tailscale().service(), Some("svc:vault"));
    assert_eq!(s.tailscale().state(), NodeStateMode::Memory);
    assert!(!s.tailscale().serve());
    for (k, v) in [
        ("WH_TAILSCALE_HOSTNAME", "-bad"),
        ("WH_TAILSCALE_HOSTNAME", "has space"),
        ("WH_TAILSCALE_HOSTNAME", "bad_underscore"),
        ("WH_TAILSCALE_SERVICE", "bad service!"),
        ("WH_TAILSCALE_STATE", "disk"),
    ] {
        let e = errs(&[(k, v)], &[]);
        assert!(e.iter().any(|x| x.key() == k), "{k}={v:?} not rejected");
    }
}

#[test]
fn single_uid_is_env_only_and_requires_userspace() {
    let s = ok(&[("WH_SINGLE_UID", "true")], &[]);
    assert!(s.single_uid());
    let e = errs(&[], &[("WH_SINGLE_UID", "true")]);
    assert!(e.iter().any(|x| x.key() == "WH_SINGLE_UID"));
    let e = errs(
        &[
            ("WH_SINGLE_UID", "true"),
            ("WH_TAILSCALE_USERSPACE", "false"),
        ],
        &[],
    );
    assert!(
        e.iter()
            .any(|x| x.key() == "WH_SINGLE_UID" || x.key() == "WH_TAILSCALE_USERSPACE")
    );
}

#[test]
fn s3_settings_require_the_full_credential_set() {
    let e = errs(&[("WH_S3_BUCKET", "vault-bucket")], &[]);
    for key in ["WH_S3_ENDPOINT", "WH_S3_ACCESS_KEY", "WH_S3_SECRET_KEY"] {
        assert!(e.iter().any(|x| x.key() == key), "missing error for {key}");
    }
    let s = ok(
        &with_s3(&[
            ("WH_S3_PREFIX", "team/vault"),
            ("WH_S3_REGION", "us-east-1"),
        ]),
        &[],
    );
    let s3 = s.s3().expect("s3");
    assert_eq!(s3.endpoint(), "https://s3.example.test");
    assert_eq!(s3.bucket(), "vault-bucket");
    assert_eq!(s3.prefix(), "team/vault");
    assert_eq!(s3.region(), "us-east-1");
    assert!(s3.path_style());
    assert!(!s3.allow_http());
    assert_eq!(s.sync_interval(), Some(Duration::from_secs(3600)));
}

#[test]
fn s3_endpoint_bucket_prefix_and_region_are_allowlisted() {
    for (key, value) in [
        ("WH_S3_ENDPOINT", "ftp://host"),
        ("WH_S3_ENDPOINT", "https://user:pass@host"),
        ("WH_S3_ENDPOINT", "https://host/path"),
        ("WH_S3_ENDPOINT", "http://example.test"),
        ("WH_S3_BUCKET", "UPPER"),
        ("WH_S3_BUCKET", "ab"),
        ("WH_S3_BUCKET", "bad_bucket"),
        ("WH_S3_PREFIX", "/leading"),
        ("WH_S3_PREFIX", "a/../b"),
        ("WH_S3_REGION", "bad region"),
    ] {
        let e = errs(&with_s3(&[(key, value)]), &[]);
        assert!(e.iter().any(|x| x.key() == key), "{key}={value} accepted");
    }
    let s = ok(
        &with_s3(&[("WH_S3_ENDPOINT", "http://127.0.0.1:9000")]),
        &[],
    );
    assert_eq!(s.s3().expect("s3").endpoint(), "http://127.0.0.1:9000");
    let s = ok(
        &with_s3(&[
            ("WH_S3_ENDPOINT", "http://internal.test"),
            ("WH_S3_ALLOW_HTTP", "true"),
        ]),
        &[],
    );
    assert!(s.s3().expect("s3").allow_http());
}

#[test]
fn ca_file_must_live_in_the_control_directory() {
    let s = ok(
        &with_s3(&[("WH_S3_CA_FILE", "/tmp/wh-cfg/state/control/ca.pem")]),
        &[],
    );
    assert_eq!(
        s.s3().expect("s3").ca_file().map(|p| p.to_str().unwrap()),
        Some("/tmp/wh-cfg/state/control/ca.pem")
    );
    for bad in [
        "/etc/ssl/ca.pem",
        "/tmp/wh-cfg/state/node/ca.pem",
        "/tmp/wh-cfg/state/control/../ca.pem",
        "control/ca.pem",
    ] {
        let e = errs(&with_s3(&[("WH_S3_CA_FILE", bad)]), &[]);
        assert!(
            e.iter().any(|x| x.key() == "WH_S3_CA_FILE"),
            "{bad} accepted"
        );
    }
}

#[test]
fn sync_interval_accepts_zero_and_rejects_out_of_range() {
    let s = ok(&with_s3(&[("WH_S3_SYNC_INTERVAL", "0")]), &[]);
    assert_eq!(s.sync_interval(), None);
    let s = ok(&with_s3(&[("WH_S3_SYNC_INTERVAL", "60")]), &[]);
    assert_eq!(s.sync_interval(), Some(Duration::from_secs(60)));
    for bad in ["-1", "nope", "604801"] {
        let e = errs(&with_s3(&[("WH_S3_SYNC_INTERVAL", bad)]), &[]);
        assert!(
            e.iter().any(|x| x.key() == "WH_S3_SYNC_INTERVAL"),
            "{bad} accepted"
        );
    }
}

#[test]
fn backup_settings_require_s3_and_bounded_cadence() {
    let e = errs(&[("WH_BACKUP_ENABLED", "true")], &[]);
    assert!(
        e.iter()
            .any(|x| x.key() == "WH_BACKUP_ENABLED" || x.key() == "WH_S3_ENDPOINT")
    );
    for key in ["WH_BACKUP_RESTORE", "WH_BACKUP_ADOPT"] {
        let e = errs(&[(key, "true")], &[]);
        assert!(
            e.iter().any(|x| x.key() == key),
            "{key} without S3 accepted"
        );
    }
    let s = ok(
        &with_s3(&[
            ("WH_BACKUP_ENABLED", "true"),
            ("WH_BACKUP_INTERVAL", "3600"),
            ("WH_BACKUP_KEEP", "10"),
            ("WH_BACKUP_RESTORE", "true"),
            ("WH_BACKUP_ADOPT", "true"),
        ]),
        &[],
    );
    let b = s.backup();
    assert!(b.enabled());
    assert_eq!(b.interval(), Duration::from_secs(3600));
    assert_eq!(b.keep(), 10);
    assert!(b.restore());
    assert!(b.adopt());
    for (key, value) in [
        ("WH_BACKUP_INTERVAL", "0"),
        ("WH_BACKUP_INTERVAL", "604801"),
        ("WH_BACKUP_KEEP", "0"),
        ("WH_BACKUP_KEEP", "1001"),
    ] {
        let e = errs(&with_s3(&[(key, value)]), &[]);
        assert!(e.iter().any(|x| x.key() == key), "{key}={value} accepted");
    }
    let s = ok(
        &with_s3(&[("WH_BACKUP_ENABLED", "true"), ("WH_BACKUP_KEEP", "1000")]),
        &[],
    );
    assert_eq!(s.backup().keep(), 1000);
}

#[test]
fn vault_env_strips_prefix_merges_and_rejects_reserved_or_bare_keys() {
    let s = ok(
        &[
            ("VAULTWARDEN_SIGNUPS_ALLOWED", "true"),
            ("VAULTWARDEN_SENDS_ALLOWED", ""),
            ("WH_TAILSCALE_AUTHKEY", "tskey-secret"),
            ("PATH", "/usr/bin"),
            ("RANDOM_VAR", "x"),
        ],
        &[
            ("VAULTWARDEN_SIGNUPS_ALLOWED", "false"),
            ("VAULTWARDEN_SENDS_ALLOWED", "true"),
            ("VAULTWARDEN_ADMIN_TOKEN", "file-token"),
        ],
    );
    assert_eq!(
        s.vault_env(),
        &[
            ("ADMIN_TOKEN".to_string(), "file-token".to_string()),
            ("SIGNUPS_ALLOWED".to_string(), "true".to_string()),
        ]
    );
    assert!(!s.vault_env().iter().any(|(k, _)| k.starts_with("WH_")));
    for (key, value) in [
        ("VAULTWARDEN_LD_PRELOAD", "/tmp/evil.so"),
        ("VAULTWARDEN_ROCKET_PORT", "1"),
        ("VAULTWARDEN_DATABASE_URL", "sqlite:///data/other.sqlite3"),
        ("VAULTWARDEN_WEB_VAULT_FOLDER", "/tmp"),
        ("VAULTWARDEN_", "x"),
        ("BARE_UPSTREAM_KEY", "x"),
    ] {
        let e = errs(&[], &[(key, value)]);
        assert!(e.iter().any(|x| x.key() == key), "{key} accepted");
    }
}
