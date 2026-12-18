//! Child process specifications and environment/allowlist grants.
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

use vh_domain::config::{NodeStateMode, Settings};
use vh_domain::process::{PathAllow, ProcessSpec};

const SYSTEM_READ: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc",
    "/proc/self",
];

const BASELINE_ENV: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "TZ",
];

const IMAGE_DEFAULTS: &[(&str, &str)] = &[
    ("ORG_ATTACHMENT_LIMIT", "0"),
    ("USER_ATTACHMENT_LIMIT", "0"),
    ("ORG_CREATION_USERS", "all"),
    ("SIGNUPS_ALLOWED", "true"),
    ("TZ", "UTC"),
    ("ENABLE_DB_WAL", "true"),
];

#[derive(Clone, Debug)]
pub struct Programs {
    pub tailscaled: String,
    pub tailscale: String,
    pub vaultwarden: String,
}

impl Default for Programs {
    fn default() -> Self {
        Self {
            tailscaled: "/usr/local/bin/tailscaled".into(),
            tailscale: "/usr/local/bin/tailscale".into(),
            vaultwarden: "/vaultwarden".into(),
        }
    }
}

/// Baseline plumbing passed to external children; secrets stay in the supervisor.
fn baseline_env() -> BTreeMap<String, String> {
    baseline_env_from(std::env::vars_os())
}

fn baseline_env_from<I>(vars: I) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut out = BTreeMap::new();
    for (key, value) in vars {
        let Some(key) = key.to_str() else {
            continue;
        };
        if BASELINE_ENV.contains(&key) {
            out.insert(key.to_owned(), value.to_string_lossy().into_owned());
        }
    }
    out
}

const DEVICE_ALLOW: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
];

/// Shared runtime visibility plus the exact binary path; never `/` or state.
/// Devices are an exact allowlist rather than the whole /dev tree.
fn base_allowlist(program: &str) -> Vec<PathAllow> {
    let mut allow: Vec<PathAllow> = SYSTEM_READ
        .iter()
        .map(|path| PathAllow::read(*path))
        .collect();
    allow.extend(DEVICE_ALLOW.iter().map(|path| PathAllow::read_write(*path)));
    allow.push(PathAllow::read(program));
    allow
}

fn base_spec(program: &str, settings: &Settings) -> ProcessSpec {
    ProcessSpec {
        program: program.to_owned(),
        args: Vec::new(),
        env: baseline_env(),
        fs_allow: base_allowlist(program),
        stdout_path: None,
        landlock_abi8_fallback: settings.landlock_abi8_fallback(),
        deny_unix_sockets: false,
    }
}

fn with_node_access(mut spec: ProcessSpec, settings: &Settings) -> ProcessSpec {
    spec.fs_allow
        .push(PathAllow::read_write(settings.layout().node_dir()));
    spec
}

pub fn tailscaled_spec(settings: &Settings, programs: &Programs) -> ProcessSpec {
    let layout = settings.layout();
    let mut spec = with_node_access(base_spec(&programs.tailscaled, settings), settings);
    let state = match settings.tailscale().state() {
        NodeStateMode::File => layout.node_state_file().to_string_lossy().into_owned(),
        NodeStateMode::Memory => "mem:".to_owned(),
    };
    spec.args = vec![
        "--state".into(),
        state,
        "--socket".into(),
        layout.node_socket().to_string_lossy().into_owned(),
        "--statedir".into(),
        layout.node_dir().to_string_lossy().into_owned(),
        "--tun=userspace-networking".into(),
    ];
    spec
}

pub fn tailscale_up_spec(
    settings: &Settings,
    programs: &Programs,
    authkey_path: Option<&Path>,
) -> ProcessSpec {
    let mut spec = with_node_access(base_spec(&programs.tailscale, settings), settings);
    let socket = settings
        .layout()
        .node_socket()
        .to_string_lossy()
        .into_owned();
    spec.args = vec!["--socket".into(), socket, "up".into()];
    if let Some(path) = authkey_path {
        spec.fs_allow.push(PathAllow::read(path));
        spec.args
            .push(format!("--auth-key=file:{}", path.to_string_lossy()));
    }
    spec.args.extend([
        "--hostname".into(),
        settings.tailscale().hostname().to_owned(),
        "--accept-dns=false".into(),
    ]);
    spec
}

pub fn tailscale_serve_clear_spec(settings: &Settings, programs: &Programs) -> Option<ProcessSpec> {
    let service = settings.tailscale().service()?;
    let mut spec = with_node_access(base_spec(&programs.tailscale, settings), settings);
    let socket = settings
        .layout()
        .node_socket()
        .to_string_lossy()
        .into_owned();
    spec.args = vec![
        "--socket".into(),
        socket,
        "serve".into(),
        "clear".into(),
        service.to_owned(),
    ];
    Some(spec)
}

pub fn tailscale_serve_spec(settings: &Settings, programs: &Programs) -> ProcessSpec {
    let mut spec = with_node_access(base_spec(&programs.tailscale, settings), settings);
    let socket = settings
        .layout()
        .node_socket()
        .to_string_lossy()
        .into_owned();
    spec.args = vec!["--socket".into(), socket, "serve".into()];
    match settings.tailscale().service() {
        Some(service) => spec.args.push(format!("--service={service}")),
        None => spec.args.push("--bg".into()),
    }
    spec.args.push("--https=443".into());
    spec.args
        .push(format!("http://127.0.0.1:{}", settings.vault_port()));
    spec
}

pub fn tailscale_serve_status_spec(
    settings: &Settings,
    programs: &Programs,
    stdout_path: std::path::PathBuf,
) -> ProcessSpec {
    let mut spec = with_node_access(base_spec(&programs.tailscale, settings), settings);
    let socket = settings
        .layout()
        .node_socket()
        .to_string_lossy()
        .into_owned();
    spec.args = vec![
        "--socket".into(),
        socket,
        "serve".into(),
        "status".into(),
        "--json".into(),
    ];
    spec.stdout_path = Some(stdout_path);
    spec
}

pub fn vaultwarden_spec(settings: &Settings, programs: &Programs) -> ProcessSpec {
    let mut spec = base_spec(&programs.vaultwarden, settings);
    spec.deny_unix_sockets = settings.landlock_abi8_fallback();
    spec.fs_allow
        .push(PathAllow::read_write(settings.layout().data_root()));
    spec.fs_allow.push(PathAllow::read("/web-vault"));
    spec.env = vaultwarden_env(settings, baseline_env());
    spec
}

fn vaultwarden_env(
    settings: &Settings,
    mut env: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    for (key, value) in IMAGE_DEFAULTS {
        env.entry((*key).to_owned())
            .or_insert_with(|| (*value).to_owned());
    }
    for (key, value) in settings.vault_env() {
        env.insert(key.clone(), value.clone());
    }
    env.insert("ROCKET_PORT".into(), settings.vault_port().to_string());
    env.insert("ROCKET_ADDRESS".into(), "127.0.0.1".into());
    env.insert(
        "DATA_FOLDER".into(),
        settings.layout().data_root().to_string_lossy().into_owned(),
    );
    env.insert("WEB_VAULT_FOLDER".into(), "/web-vault".into());
    if !Path::new("/web-vault/index.html").exists() {
        env.insert("WEB_VAULT_ENABLED".into(), "false".into());
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;
    use vh_domain::config::resolve;
    use vh_domain::paths::Layout;

    #[test]
    fn baseline_env_keeps_only_plumbing_and_merges_into_vault_env() {
        let baseline = baseline_env_from(vec![
            (
                OsString::from("HTTPS_PROXY"),
                OsString::from("http://proxy.internal:3128"),
            ),
            (
                OsString::from("SSL_CERT_FILE"),
                OsString::from("/etc/ca.pem"),
            ),
            (OsString::from("TZ"), OsString::from("Europe/Berlin")),
            (
                OsString::from("SECRET_TOKEN"),
                OsString::from("must-not-pass"),
            ),
        ]);
        assert_eq!(
            baseline.get("HTTPS_PROXY").map(String::as_str),
            Some("http://proxy.internal:3128")
        );
        assert_eq!(
            baseline.get("SSL_CERT_FILE").map(String::as_str),
            Some("/etc/ca.pem")
        );
        assert!(!baseline.contains_key("SECRET_TOKEN"));

        let layout = Layout::new("/tmp/vh-env-test-data", "/tmp/vh-env-test-state");
        let settings = resolve(&[], &[], layout).expect("settings");
        let env = vaultwarden_env(&settings, baseline);
        assert_eq!(
            env.get("HTTPS_PROXY").map(String::as_str),
            Some("http://proxy.internal:3128")
        );
        assert_eq!(
            env.get("SSL_CERT_FILE").map(String::as_str),
            Some("/etc/ca.pem")
        );
        assert_eq!(
            env.get("TZ").map(String::as_str),
            Some("Europe/Berlin"),
            "baseline TZ must beat the image default"
        );
        assert_eq!(env.get("SIGNUPS_ALLOWED").map(String::as_str), Some("true"));
        assert!(!env.contains_key("SECRET_TOKEN"));
    }
}
