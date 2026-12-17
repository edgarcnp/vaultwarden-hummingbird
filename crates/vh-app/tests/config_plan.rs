use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use vh_app::config_plan::{PlanError, load, load_with};
use vh_domain::config::NodeStateMode;
use vh_domain::paths::Layout;

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-config-{}-{}-{}",
        name,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn layout(root: &Path) -> Layout {
    Layout::new(root.join("data"), root.join("state"))
}

fn pair(k: &str, v: &str) -> (String, String) {
    (k.to_string(), v.to_string())
}

fn auth() -> (String, String) {
    pair("VH_TAILSCALE_AUTHKEY", "tskey-test")
}

fn s3_pairs() -> Vec<(String, String)> {
    vec![
        pair("VH_S3_ENDPOINT", "https://s3.example.test"),
        pair("VH_S3_BUCKET", "vault-bucket"),
        pair("VH_S3_PREFIX", "team"),
        pair("VH_S3_ACCESS_KEY", "AKIA"),
        pair("VH_S3_SECRET_KEY", "secret"),
    ]
}

fn write_env_file(l: &Layout, text: &str) {
    if let Some(parent) = l.env_file().parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(l.env_file(), text).unwrap();
}

fn write_identity(l: &Layout) {
    std::fs::create_dir_all(l.node_dir()).unwrap();
    std::fs::write(
        l.node_state_file(),
        r#"{"_machinekey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#,
    )
    .unwrap();
}

#[test]
fn loads_fixed_env_file_with_process_env_precedence() {
    let root = scratch("precedence");
    let l = layout(&root);
    write_env_file(
        &l,
        "# comment\nVH_GATE_PORT=9090\nVH_TAILSCALE_AUTHKEY=filekey\nVAULTWARDEN_DOMAIN=vault.example\nVAULTWARDEN_SIGNUPS_ALLOWED=false\n",
    );
    let env = vec![pair("VH_GATE_PORT", "9100")];
    let plan = load_with(&l, &env).expect("plan");
    let s = plan.settings();
    assert_eq!(s.gate_port(), 9100);
    assert_eq!(s.vault_port(), 9101);
    assert_eq!(s.tailscale().authkey(), Some("filekey"));
    let env_map: std::collections::BTreeMap<_, _> = s.vault_env().iter().cloned().collect();
    assert_eq!(
        env_map.get("DOMAIN").map(String::as_str),
        Some("vault.example")
    );
    assert_eq!(
        env_map.get("SIGNUPS_ALLOWED").map(String::as_str),
        Some("false")
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn missing_env_file_is_allowed_but_symlinked_file_is_refused() {
    let root = scratch("envfile");
    let l = layout(&root);
    let env = vec![auth()];
    let plan = load_with(&l, &env).expect("missing env file ok");
    assert_eq!(plan.settings().gate_port(), 8080);

    let outside = root.join("outside.env");
    std::fs::write(&outside, "VH_GATE_PORT=9999\n").unwrap();
    std::fs::create_dir_all(l.control_dir()).unwrap();
    std::os::unix::fs::symlink(&outside, l.env_file()).unwrap();
    assert!(matches!(load_with(&l, &env), Err(PlanError::EnvFile(_))));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn strict_env_file_errors_are_reported_with_lines_or_keys() {
    let root = scratch("strict");
    let l = layout(&root);
    let env = vec![auth()];
    write_env_file(&l, "VH_GATE_PORT=8080\nVH_GATE_PORT=8081\n");
    match load_with(&l, &env) {
        Err(PlanError::Parse(errors)) => {
            assert_eq!(errors.len(), 1);
            assert_eq!(errors[0].line, 2);
        }
        other => panic!("expected parse error, got {other:?}"),
    }
    write_env_file(&l, "VH_SINGLE_UID=true\n");
    match load_with(&l, &env) {
        Err(PlanError::Resolve(errors)) => assert!(
            errors.iter().any(|e| e.key() == "VH_SINGLE_UID"),
            "{errors:?}"
        ),
        other => panic!("expected resolve error, got {other:?}"),
    }
    write_env_file(&l, "VH_UNKNOWN_KEY=x\n");
    assert!(matches!(load_with(&l, &env), Err(PlanError::Resolve(_))));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn runtime_requires_an_identity_source_and_accepts_real_state_or_authkey() {
    let root = scratch("identity");
    let l = layout(&root);
    assert!(matches!(load_with(&l, &[]), Err(PlanError::Runtime(_))));

    // Auth key counts even with no state file.
    assert!(load_with(&l, &[auth()]).is_ok());

    // A real local machine key satisfies the gate after tailscaled login.
    write_identity(&l);
    assert!(load_with(&l, &[]).is_ok());

    // Placeholder or malformed state is not an identity.
    std::fs::write(l.node_state_file(), "{}").unwrap();
    assert!(matches!(load_with(&l, &[]), Err(PlanError::Runtime(_))));
    std::fs::write(l.node_state_file(), "not json").unwrap();
    assert!(matches!(load_with(&l, &[]), Err(PlanError::Runtime(_))));

    // S3 sync can supply the identity on a fresh node.
    let mut pairs = s3_pairs();
    let s = load_with(&l, &pairs);
    assert!(s.is_ok(), "sync can supply identity: {s:?}");
    assert_eq!(
        s.unwrap().settings().tailscale().state(),
        NodeStateMode::File
    );
    // Explicit memory state has no persisted local identity, so S3 sync
    // cannot supply one at the next boot; an auth key is required.
    pairs.push(pair("VH_TAILSCALE_STATE", "memory"));
    assert!(
        matches!(load_with(&l, &pairs), Err(PlanError::Runtime(_))),
        "memory state plus S3 needs an auth key: {pairs:?}"
    );
    pairs.push(auth());
    assert!(
        load_with(&l, &pairs).is_ok(),
        "auth key covers memory state: {pairs:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn memory_state_without_authkey_or_sync_is_refused() {
    let root = scratch("memstate");
    let l = layout(&root);
    write_identity(&l);
    let pairs = vec![pair("VH_TAILSCALE_STATE", "memory")];
    assert!(
        matches!(load_with(&l, &pairs), Err(PlanError::Runtime(_))),
        "in-memory state cannot borrow the file identity"
    );
    let mut with_auth = pairs;
    with_auth.push(auth());
    assert!(load_with(&l, &with_auth).is_ok());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ca_file_is_verified_at_runtime_and_must_be_a_readable_pem() {
    let root = scratch("cafile");
    let l = layout(&root);
    let ca = l.control_dir().join("ca.pem");
    let mut pairs = s3_pairs();
    pairs.push(auth());
    pairs.push(pair("VH_S3_CA_FILE", ca.to_str().unwrap()));
    assert!(
        matches!(load_with(&l, &pairs), Err(PlanError::Runtime(_))),
        "missing CA must fail"
    );
    std::fs::create_dir_all(l.control_dir()).unwrap();
    std::fs::write(&ca, b"not a certificate").unwrap();
    assert!(matches!(load_with(&l, &pairs), Err(PlanError::Runtime(_))));
    std::fs::write(
        &ca,
        b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    assert!(load_with(&l, &pairs).is_ok());
    let link = l.control_dir().join("ca-link.pem");
    std::os::unix::fs::symlink(&ca, &link).unwrap();
    pairs.retain(|(k, _)| k != "VH_S3_CA_FILE");
    pairs.push(pair("VH_S3_CA_FILE", link.to_str().unwrap()));
    assert!(matches!(load_with(&l, &pairs), Err(PlanError::Runtime(_))));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn production_load_reads_process_environment_without_needing_env_file() {
    let root = scratch("prodload");
    let l = layout(&root);
    // No env file and no env keys: authkey requirement should fail deterministically.
    // SAFETY: test is single-threaded with respect to this variable and no other
    // test reads VH_TAILSCALE_AUTHKEY from the process env.
    unsafe { std::env::set_var("VH_TAILSCALE_AUTHKEY", "tskey-process") };
    let result = load(&l);
    unsafe { std::env::remove_var("VH_TAILSCALE_AUTHKEY") };
    assert!(result.is_ok(), "{result:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn config_plan_debug_redacts_vault_environment_values() {
    let root = scratch("debug-redact");
    let l = layout(&root);
    let env = vec![auth(), pair("VAULTWARDEN_ADMIN_TOKEN", "plan-secret-token")];
    let plan = load_with(&l, &env).expect("plan");
    let dbg = format!("{plan:?}");
    assert!(
        !dbg.contains("plan-secret-token"),
        "secret leaked in ConfigPlan Debug: {dbg}"
    );
    assert!(dbg.contains("ADMIN_TOKEN"), "key context missing: {dbg}");
    let _ = std::fs::remove_dir_all(&root);
}
