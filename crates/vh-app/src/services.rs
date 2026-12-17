//! Child process specifications and environment/allowlist grants.
use std::collections::BTreeMap;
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
    let mut out = BTreeMap::new();
    for (key, value) in std::env::vars_os() {
        let Some(key) = key.to_str() else {
            continue;
        };
        if BASELINE_ENV.contains(&key) {
            out.insert(key.to_owned(), value.to_string_lossy().into_owned());
        }
    }
    out
}

/// Shared runtime visibility plus the exact binary path; never `/` or state.
fn base_allowlist(program: &str) -> Vec<PathAllow> {
    let mut allow: Vec<PathAllow> = SYSTEM_READ
        .iter()
        .map(|path| PathAllow::read(*path))
        .collect();
    allow.push(PathAllow::read_write("/dev"));
    allow.push(PathAllow::read(program));
    allow
}

fn base_spec(program: &str) -> ProcessSpec {
    ProcessSpec {
        program: program.to_owned(),
        args: Vec::new(),
        env: baseline_env(),
        fs_allow: base_allowlist(program),
        stdout_path: None,
    }
}

fn with_node_access(mut spec: ProcessSpec, settings: &Settings) -> ProcessSpec {
    spec.fs_allow
        .push(PathAllow::read_write(settings.layout().node_dir()));
    spec
}

pub fn tailscaled_spec(settings: &Settings, programs: &Programs) -> ProcessSpec {
    let layout = settings.layout();
    let mut spec = with_node_access(base_spec(&programs.tailscaled), settings);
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
    let mut spec = with_node_access(base_spec(&programs.tailscale), settings);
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
    let mut spec = with_node_access(base_spec(&programs.tailscale), settings);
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
    let mut spec = with_node_access(base_spec(&programs.tailscale), settings);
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
    let mut spec = with_node_access(base_spec(&programs.tailscale), settings);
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
    let mut spec = base_spec(&programs.vaultwarden);
    spec.fs_allow
        .push(PathAllow::read_write(settings.layout().data_root()));
    spec.fs_allow.push(PathAllow::read("/web-vault"));
    let mut env: BTreeMap<String, String> = IMAGE_DEFAULTS
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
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
    spec.env = env;
    spec
}
