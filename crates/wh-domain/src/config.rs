//! Declarative configuration schema and pure resolution.
//!
//! Every supervisor key is listed once in SCHEMA. Resolution never performs
//! I/O: it merges process env over the fixed env file over schema defaults,
//! validates everything, and collects all errors without echoing values.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::paths::Layout;

/// How a schema value is parsed and validated.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Bool,
    Port,
    Seconds { min: u64, max: u64 },
    Count { min: u64, max: u64 },
    Text,
    Hostname,
    Endpoint,
    Bucket,
    Prefix,
    Choice(&'static [&'static str]),
    ContainedPath,
    Service,
}

/// One declared configuration key.
#[derive(Clone, Copy, Debug)]
pub struct KeyDef {
    pub name: &'static str,
    pub kind: Kind,
    pub default: Option<&'static str>,
    pub secret: bool,
    pub summary: &'static str,
}

/// The complete supervisor key universe. Sorted by name; kept exhaustive by test.
pub const SCHEMA: &[KeyDef] = &[
    KeyDef {
        name: "WH_BACKUP_ADOPT",
        kind: Kind::Bool,
        default: Some("false"),
        secret: false,
        summary: "Adopt the bucket's newest backup generation for a non-empty database.",
    },
    KeyDef {
        name: "WH_BACKUP_ENABLED",
        kind: Kind::Bool,
        default: Some("false"),
        secret: false,
        summary: "Enable periodic SQLite dumps to S3.",
    },
    KeyDef {
        name: "WH_BACKUP_INTERVAL",
        kind: Kind::Seconds {
            min: 1,
            max: 604_800,
        },
        default: Some("21600"),
        secret: false,
        summary: "Seconds between database dumps.",
    },
    KeyDef {
        name: "WH_BACKUP_KEEP",
        kind: Kind::Count { min: 1, max: 1000 },
        default: Some("3"),
        secret: false,
        summary: "Number of database dumps retained.",
    },
    KeyDef {
        name: "WH_BACKUP_RESTORE",
        kind: Kind::Bool,
        default: Some("false"),
        secret: false,
        summary: "Restore the newest usable dump into an empty database at boot.",
    },
    KeyDef {
        name: "WH_GATE_PORT",
        kind: Kind::Port,
        default: Some("8080"),
        secret: false,
        summary: "Public health-gate listen port.",
    },
    KeyDef {
        name: "WH_S3_ACCESS_KEY",
        kind: Kind::Text,
        default: None,
        secret: true,
        summary: "S3 access key id.",
    },
    KeyDef {
        name: "WH_S3_ALLOW_HTTP",
        kind: Kind::Bool,
        default: Some("false"),
        secret: false,
        summary: "Permit plaintext HTTP to a non-loopback S3 endpoint.",
    },
    KeyDef {
        name: "WH_S3_BUCKET",
        kind: Kind::Bucket,
        default: None,
        secret: false,
        summary: "S3 bucket name.",
    },
    KeyDef {
        name: "WH_S3_CA_FILE",
        kind: Kind::ContainedPath,
        default: None,
        secret: false,
        summary: "PEM CA bundle inside /state/control.",
    },
    KeyDef {
        name: "WH_S3_ENDPOINT",
        kind: Kind::Endpoint,
        default: None,
        secret: false,
        summary: "S3 endpoint origin (https required unless loopback or allowed).",
    },
    KeyDef {
        name: "WH_S3_PATH_STYLE",
        kind: Kind::Bool,
        default: Some("true"),
        secret: false,
        summary: "Use path-style bucket addressing.",
    },
    KeyDef {
        name: "WH_S3_PREFIX",
        kind: Kind::Prefix,
        default: None,
        secret: false,
        summary: "Bucket key prefix.",
    },
    KeyDef {
        name: "WH_S3_REGION",
        kind: Kind::Text,
        default: Some("auto"),
        secret: false,
        summary: "SigV4 region.",
    },
    KeyDef {
        name: "WH_S3_SECRET_KEY",
        kind: Kind::Text,
        default: None,
        secret: true,
        summary: "S3 secret access key.",
    },
    KeyDef {
        name: "WH_S3_SYNC_INTERVAL",
        kind: Kind::Seconds {
            min: 0,
            max: 604_800,
        },
        default: Some("3600"),
        secret: false,
        summary: "Seconds between state-sync pushes; 0 disables periodic pushes.",
    },
    KeyDef {
        name: "WH_SINGLE_UID",
        kind: Kind::Bool,
        default: Some("false"),
        secret: false,
        summary: "Run children as the supervisor uid/gid; process env only.",
    },
    KeyDef {
        name: "WH_TAILSCALE_AUTHKEY",
        kind: Kind::Text,
        default: None,
        secret: true,
        summary: "Tailscale auth key for first join.",
    },
    KeyDef {
        name: "WH_TAILSCALE_HOSTNAME",
        kind: Kind::Hostname,
        default: Some("vaultwarden-hummingbird"),
        secret: false,
        summary: "Tailscale node hostname.",
    },
    KeyDef {
        name: "WH_TAILSCALE_SERVE",
        kind: Kind::Bool,
        default: Some("true"),
        secret: false,
        summary: "Publish the vault over tailnet HTTPS.",
    },
    KeyDef {
        name: "WH_TAILSCALE_SERVICE",
        kind: Kind::Service,
        default: None,
        secret: false,
        summary: "Optional Tailscale service reference (svc:name).",
    },
    KeyDef {
        name: "WH_TAILSCALE_STATE",
        kind: Kind::Choice(&["file", "memory"]),
        default: Some("file"),
        secret: false,
        summary: "Node identity persistence mode.",
    },
    KeyDef {
        name: "WH_TAILSCALE_USERSPACE",
        kind: Kind::Bool,
        default: Some("true"),
        secret: false,
        summary: "Use userspace networking rather than TUN.",
    },
    KeyDef {
        name: "WH_VAULT_PORT",
        kind: Kind::Port,
        default: None,
        secret: false,
        summary: "Loopback Vaultwarden port; defaults to gate port + 1.",
    },
];

/// Keys that may only be set in the process environment, never the env file.
const PROCESS_ONLY_KEYS: &[&str] = &["WH_SINGLE_UID"];

/// Keys that activate S3 configuration when present and non-empty.
const S3_KEYS: &[&str] = &[
    "WH_S3_ACCESS_KEY",
    "WH_S3_ALLOW_HTTP",
    "WH_S3_BUCKET",
    "WH_S3_CA_FILE",
    "WH_S3_ENDPOINT",
    "WH_S3_PATH_STYLE",
    "WH_S3_PREFIX",
    "WH_S3_REGION",
    "WH_S3_SECRET_KEY",
    "WH_S3_SYNC_INTERVAL",
];

/// Child environment names the supervisor pins or considers unsafe to inherit.
const RESERVED_CHILD_KEYS: &[&str] = &[
    "DATABASE_URL",
    "DATA_FOLDER",
    "PATH",
    "ROCKET_ADDRESS",
    "ROCKET_PORT",
    "WEB_VAULT_ENABLED",
    "WEB_VAULT_FOLDER",
];

fn schema_def(name: &str) -> Option<&'static KeyDef> {
    SCHEMA.iter().find(|def| def.name == name)
}

/// A secret value whose Debug rendering is always redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Reveal for the one adapter that needs the bytes.
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// One configuration error; never contains values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    key: String,
    message: String,
}

impl ConfigError {
    fn new(key: &str, message: impl Into<String>) -> Self {
        Self {
            key: key.to_owned(),
            message: message.into(),
        }
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.key, self.message)
    }
}

impl std::error::Error for ConfigError {}

/// Syntax error in the fixed env file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for FileError {}

/// Parse the strict env file: KEY=VALUE lines, full-line comments, no
/// expansion, no inline comments, duplicate keys refused.
pub fn parse_env_file(text: &str) -> Result<Vec<(String, String)>, Vec<FileError>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut errors = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            errors.push(FileError {
                line: line_no,
                message: "expected KEY=VALUE".into(),
            });
            continue;
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        if !valid_ident(key) {
            errors.push(FileError {
                line: line_no,
                message: "invalid key name".into(),
            });
            continue;
        }
        if value.chars().any(char::is_control) {
            errors.push(FileError {
                line: line_no,
                message: "value contains a control character".into(),
            });
            continue;
        }
        if !seen.insert(key.to_owned()) {
            errors.push(FileError {
                line: line_no,
                message: format!("duplicate key {key}"),
            });
            continue;
        }
        out.push((key.to_owned(), value.to_owned()));
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

fn valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Resolved node identity persistence mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeStateMode {
    File,
    Memory,
}

#[derive(Clone, Debug)]
pub struct TailscaleSettings {
    authkey: Option<SecretString>,
    hostname: String,
    serve: bool,
    service: Option<String>,
    userspace: bool,
    state: NodeStateMode,
}

impl TailscaleSettings {
    pub fn authkey(&self) -> Option<&str> {
        self.authkey.as_ref().map(SecretString::reveal)
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub fn serve(&self) -> bool {
        self.serve
    }

    pub fn service(&self) -> Option<&str> {
        self.service.as_deref()
    }

    pub fn userspace(&self) -> bool {
        self.userspace
    }

    pub fn state(&self) -> NodeStateMode {
        self.state
    }
}

#[derive(Clone, Debug)]
pub struct S3Settings {
    endpoint: String,
    bucket: String,
    prefix: String,
    access_key: SecretString,
    secret_key: SecretString,
    region: String,
    path_style: bool,
    allow_http: bool,
    ca_file: Option<PathBuf>,
}

impl S3Settings {
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn access_key(&self) -> &str {
        self.access_key.reveal()
    }

    pub fn secret_key(&self) -> &str {
        self.secret_key.reveal()
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn path_style(&self) -> bool {
        self.path_style
    }

    pub fn allow_http(&self) -> bool {
        self.allow_http
    }

    pub fn ca_file(&self) -> Option<&Path> {
        self.ca_file.as_deref()
    }

    /// Join the normalized prefix with a key suffix.
    pub fn object_key(&self, suffix: &str) -> String {
        if self.prefix.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}/{}", self.prefix, suffix)
        }
    }
}

#[derive(Clone, Debug)]
pub struct BackupSettings {
    enabled: bool,
    interval: Duration,
    keep: u32,
    restore: bool,
    adopt: bool,
    db_path: PathBuf,
}

impl BackupSettings {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    pub fn keep(&self) -> u32 {
        self.keep
    }

    pub fn restore(&self) -> bool {
        self.restore
    }

    pub fn adopt(&self) -> bool {
        self.adopt
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}

/// Fully resolved, validated settings.
#[derive(Clone, Debug)]
pub struct Settings {
    layout: Layout,
    gate_port: u16,
    vault_port: u16,
    single_uid: bool,
    tailscale: TailscaleSettings,
    s3: Option<S3Settings>,
    sync_interval: Option<Duration>,
    backup: BackupSettings,
    vault_env: Vec<(String, String)>,
}

impl Settings {
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn gate_port(&self) -> u16 {
        self.gate_port
    }

    pub fn vault_port(&self) -> u16 {
        self.vault_port
    }

    pub fn single_uid(&self) -> bool {
        self.single_uid
    }

    pub fn tailscale(&self) -> &TailscaleSettings {
        &self.tailscale
    }

    pub fn s3(&self) -> Option<&S3Settings> {
        self.s3.as_ref()
    }

    pub fn sync_interval(&self) -> Option<Duration> {
        self.sync_interval
    }

    pub fn backup(&self) -> &BackupSettings {
        &self.backup
    }

    pub fn vault_env(&self) -> &[(String, String)] {
        &self.vault_env
    }
}

struct Sources<'a> {
    env: BTreeMap<&'a str, &'a str>,
    file: BTreeMap<&'a str, &'a str>,
}

impl<'a> Sources<'a> {
    /// First non-empty value: process env, then file, then schema default.
    fn raw(&self, key: &str) -> Option<&'a str> {
        if let Some(v) = self.env.get(key).filter(|v| !v.is_empty()) {
            return Some(v);
        }
        if let Some(v) = self.file.get(key).filter(|v| !v.is_empty()) {
            return Some(v);
        }
        schema_def(key).and_then(|d| d.default)
    }

    fn present(&self, key: &str) -> bool {
        self.env.get(key).is_some_and(|v| !v.is_empty())
            || self.file.get(key).is_some_and(|v| !v.is_empty())
    }
}

/// Resolve raw sources against the schema and layout.
pub fn resolve(
    env_pairs: &[(String, String)],
    file_pairs: &[(String, String)],
    layout: Layout,
) -> Result<Settings, Vec<ConfigError>> {
    let mut errors = Vec::new();
    let mut env = BTreeMap::new();
    for (k, v) in env_pairs {
        if k.starts_with("WH_") {
            if schema_def(k).is_none() {
                errors.push(ConfigError::new(k, "unknown supervisor key"));
            } else if v.chars().any(char::is_control) {
                errors.push(ConfigError::new(k, "value contains a control character"));
            } else {
                env.insert(k.as_str(), v.trim());
            }
        }
    }
    let mut file = BTreeMap::new();
    for (k, v) in file_pairs {
        if PROCESS_ONLY_KEYS.contains(&k.as_str()) {
            errors.push(ConfigError::new(
                k,
                "may only be set in the process environment",
            ));
            continue;
        }
        if k.starts_with("WH_") {
            if schema_def(k).is_none() {
                errors.push(ConfigError::new(k, "unknown supervisor key"));
                continue;
            }
            if file.insert(k.as_str(), v.as_str()).is_some() {
                errors.push(ConfigError::new(k, "duplicate key in environment file"));
            }
        } else if k.starts_with("VAULTWARDEN_") {
            if file.insert(k.as_str(), v.as_str()).is_some() {
                errors.push(ConfigError::new(k, "duplicate key in environment file"));
            }
        } else {
            errors.push(ConfigError::new(
                k,
                "unknown key namespace in environment file",
            ));
        }
    }
    let src = Sources { env, file };

    let gate_port = parse_port(&src, "WH_GATE_PORT", &mut errors).unwrap_or(8080);
    let vault_port = if src.present("WH_VAULT_PORT") || src.raw("WH_VAULT_PORT").is_some() {
        parse_port(&src, "WH_VAULT_PORT", &mut errors).unwrap_or(8081)
    } else if gate_port == u16::MAX {
        errors.push(ConfigError::new(
            "WH_GATE_PORT",
            "leaves no room for the loopback vault port",
        ));
        8081
    } else {
        gate_port + 1
    };
    if gate_port != 0 && vault_port == gate_port {
        errors.push(ConfigError::new(
            "WH_VAULT_PORT",
            "must differ from WH_GATE_PORT",
        ));
    }

    let single_uid = parse_bool(&src, "WH_SINGLE_UID", &mut errors).unwrap_or(false);
    let userspace = parse_bool(&src, "WH_TAILSCALE_USERSPACE", &mut errors).unwrap_or(true);
    if single_uid && !userspace {
        errors.push(ConfigError::new(
            "WH_SINGLE_UID",
            "requires WH_TAILSCALE_USERSPACE=true",
        ));
    }

    let authkey = parse_optional(&src, "WH_TAILSCALE_AUTHKEY", &mut errors)
        .filter(|v| !v.is_empty())
        .map(|v| SecretString(v));
    let hostname = parse_hostname(&src, "WH_TAILSCALE_HOSTNAME", &mut errors)
        .unwrap_or_else(|| "vaultwarden-hummingbird".to_owned());
    let serve = parse_bool(&src, "WH_TAILSCALE_SERVE", &mut errors).unwrap_or(true);
    let service = parse_service(&src, "WH_TAILSCALE_SERVICE", &mut errors);
    let state = match src.raw("WH_TAILSCALE_STATE") {
        Some("memory") => NodeStateMode::Memory,
        Some("file") | None => NodeStateMode::File,
        Some(_) => {
            errors.push(ConfigError::new(
                "WH_TAILSCALE_STATE",
                "expected 'file' or 'memory'",
            ));
            NodeStateMode::File
        }
    };

    let s3_requested = S3_KEYS.iter().any(|k| src.present(k));
    let allow_http = parse_bool(&src, "WH_S3_ALLOW_HTTP", &mut errors).unwrap_or(false);
    let s3 = if s3_requested {
        let endpoint = parse_endpoint(&src, allow_http, &mut errors);
        let bucket = parse_bucket(&src, &mut errors);
        let access = parse_required_text(&src, "WH_S3_ACCESS_KEY", &mut errors).map(SecretString);
        let secret = parse_required_text(&src, "WH_S3_SECRET_KEY", &mut errors).map(SecretString);
        let region = parse_region(&src, &mut errors);
        let prefix = parse_prefix(&src, &mut errors);
        let path_style = parse_bool(&src, "WH_S3_PATH_STYLE", &mut errors).unwrap_or(true);
        let ca_file = parse_ca_file(&src, &layout, &mut errors);
        match (endpoint, bucket, access, secret) {
            (Some(endpoint), Some(bucket), Some(access_key), Some(secret_key)) => {
                Some(S3Settings {
                    endpoint,
                    bucket,
                    prefix: prefix.unwrap_or_default(),
                    access_key,
                    secret_key,
                    region: region.unwrap_or_else(|| "auto".to_owned()),
                    path_style,
                    allow_http,
                    ca_file,
                })
            }
            _ => None,
        }
    } else {
        None
    };

    let sync_interval = if s3.is_some() {
        match parse_seconds(&src, "WH_S3_SYNC_INTERVAL", &mut errors).unwrap_or(3600) {
            0 => None,
            secs => Some(Duration::from_secs(secs)),
        }
    } else {
        None
    };

    let enabled = parse_bool(&src, "WH_BACKUP_ENABLED", &mut errors).unwrap_or(false);
    let restore = parse_bool(&src, "WH_BACKUP_RESTORE", &mut errors).unwrap_or(false);
    let adopt = parse_bool(&src, "WH_BACKUP_ADOPT", &mut errors).unwrap_or(false);
    let interval = Duration::from_secs(
        parse_seconds(&src, "WH_BACKUP_INTERVAL", &mut errors).unwrap_or(21_600),
    );
    let keep = parse_count(&src, "WH_BACKUP_KEEP", &mut errors).unwrap_or(3) as u32;
    if s3.is_none() {
        for (flag, name) in [
            (enabled, "WH_BACKUP_ENABLED"),
            (restore, "WH_BACKUP_RESTORE"),
            (adopt, "WH_BACKUP_ADOPT"),
        ] {
            if flag {
                errors.push(ConfigError::new(
                    name,
                    "requires S3 configuration (WH_S3_*)",
                ));
            }
        }
    }

    let vault_env = match resolve_vault_env(env_pairs, file_pairs) {
        Ok(v) => v,
        Err(mut e) => {
            errors.append(&mut e);
            Vec::new()
        }
    };

    if !errors.is_empty() {
        return Err(errors);
    }

    Ok(Settings {
        layout: layout.clone(),
        gate_port,
        vault_port,
        single_uid,
        tailscale: TailscaleSettings {
            authkey,
            hostname,
            serve,
            service,
            userspace,
            state,
        },
        s3,
        sync_interval,
        backup: BackupSettings {
            enabled,
            interval,
            keep,
            restore,
            adopt,
            db_path: layout.db_path(),
        },
        vault_env,
    })
}

fn parse_bool(src: &Sources<'_>, key: &str, errors: &mut Vec<ConfigError>) -> Option<bool> {
    let Some(raw) = src.raw(key) else { return None };
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => {
            errors.push(ConfigError::new(key, "expected a boolean"));
            None
        }
    }
}

fn parse_port(src: &Sources<'_>, key: &str, errors: &mut Vec<ConfigError>) -> Option<u16> {
    let raw = src.raw(key)?;
    match raw.parse::<u16>() {
        Ok(0) | Err(_) => {
            errors.push(ConfigError::new(key, "expected a TCP port in 1-65535"));
            None
        }
        Ok(port) => Some(port),
    }
}

fn parse_seconds(src: &Sources<'_>, key: &str, errors: &mut Vec<ConfigError>) -> Option<u64> {
    let raw = src.raw(key)?;
    let (min, max) = match schema_def(key).map(|d| d.kind) {
        Some(Kind::Seconds { min, max }) => (min, max),
        _ => (0, u64::MAX),
    };
    parse_bounded_u64(key, raw, min, max, "seconds", errors)
}

fn parse_count(src: &Sources<'_>, key: &str, errors: &mut Vec<ConfigError>) -> Option<u64> {
    let raw = src.raw(key)?;
    let (min, max) = match schema_def(key).map(|d| d.kind) {
        Some(Kind::Count { min, max }) => (min, max),
        _ => (0, u64::MAX),
    };
    parse_bounded_u64(key, raw, min, max, "count", errors)
}

fn parse_bounded_u64(
    key: &str,
    raw: &str,
    min: u64,
    max: u64,
    what: &str,
    errors: &mut Vec<ConfigError>,
) -> Option<u64> {
    match raw.parse::<u64>() {
        Ok(v) if v >= min && v <= max => Some(v),
        _ => {
            errors.push(ConfigError::new(
                key,
                format!("expected {what} in {min}-{max}"),
            ));
            None
        }
    }
}

fn parse_optional(src: &Sources<'_>, key: &str, errors: &mut Vec<ConfigError>) -> Option<String> {
    let raw = src.raw(key)?;
    if raw.chars().any(char::is_control) {
        errors.push(ConfigError::new(key, "value contains a control character"));
        return None;
    }
    Some(raw.to_owned())
}

fn parse_required_text(
    src: &Sources<'_>,
    key: &str,
    errors: &mut Vec<ConfigError>,
) -> Option<String> {
    match parse_optional(src, key, errors) {
        Some(v) if !v.is_empty() => Some(v),
        _ => {
            errors.push(ConfigError::new(key, "required when S3 is configured"));
            None
        }
    }
}

fn parse_hostname(src: &Sources<'_>, key: &str, errors: &mut Vec<ConfigError>) -> Option<String> {
    let raw = src.raw(key)?;
    let ok = !raw.is_empty()
        && raw.len() <= 63
        && raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !raw.starts_with('-')
        && !raw.ends_with('-');
    if !ok {
        errors.push(ConfigError::new(key, "expected a DNS hostname label"));
        return None;
    }
    Some(raw.to_owned())
}

fn parse_service(src: &Sources<'_>, key: &str, errors: &mut Vec<ConfigError>) -> Option<String> {
    let raw = src.raw(key)?;
    if raw.is_empty() {
        return None;
    }
    let Some(rest) = raw.strip_prefix("svc:") else {
        errors.push(ConfigError::new(key, "expected svc:<name>"));
        return None;
    };
    let ok = !rest.is_empty()
        && rest.len() <= 63
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        errors.push(ConfigError::new(key, "expected svc:<name>"));
        return None;
    }
    Some(raw.to_owned())
}

fn parse_endpoint(
    src: &Sources<'_>,
    allow_http: bool,
    errors: &mut Vec<ConfigError>,
) -> Option<String> {
    let key = "WH_S3_ENDPOINT";
    let Some(raw) = src.raw(key) else {
        errors.push(ConfigError::new(key, "required when S3 is configured"));
        return None;
    };
    if raw.is_empty() {
        errors.push(ConfigError::new(key, "required when S3 is configured"));
        return None;
    }
    let (scheme, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        ("http", rest)
    } else {
        errors.push(ConfigError::new(key, "expected an http(s) endpoint origin"));
        return None;
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        errors.push(ConfigError::new(
            key,
            "expected an endpoint origin without credentials or path",
        ));
        return None;
    }
    let host = if let Some(inner) = rest.strip_prefix('[') {
        let Some((host, after)) = inner.split_once(']') else {
            errors.push(ConfigError::new(key, "invalid bracketed host"));
            return None;
        };
        if host.is_empty()
            || !host
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            errors.push(ConfigError::new(key, "invalid host"));
            return None;
        }
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                errors.push(ConfigError::new(key, "invalid authority"));
                return None;
            };
            if !valid_port(port) {
                errors.push(ConfigError::new(key, "invalid port"));
                return None;
            }
        }
        host
    } else {
        let (host, port) = match rest.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (rest, None),
        };
        if let Some(port) = port
            && !valid_port(port)
        {
            errors.push(ConfigError::new(key, "invalid port"));
            return None;
        }
        if host.is_empty()
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        {
            errors.push(ConfigError::new(key, "invalid host"));
            return None;
        }
        host
    };
    let loopback = host == "localhost" || host == "127.0.0.1" || host == "::1";
    if scheme == "http" && !allow_http && !loopback {
        errors.push(ConfigError::new(
            key,
            "plain HTTP requires WH_S3_ALLOW_HTTP=true",
        ));
        return None;
    }
    Some(raw.to_owned())
}

fn valid_port(port: &str) -> bool {
    matches!(port.parse::<u16>(), Ok(1..=u16::MAX))
}

fn parse_bucket(src: &Sources<'_>, errors: &mut Vec<ConfigError>) -> Option<String> {
    let key = "WH_S3_BUCKET";
    let raw = src.raw(key)?;
    if raw.is_empty() {
        errors.push(ConfigError::new(key, "required when S3 is configured"));
        return None;
    }
    let ok = (3..=63).contains(&raw.len())
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
        && raw
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && raw
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && !raw.contains("..");
    if !ok {
        errors.push(ConfigError::new(key, "expected a valid bucket name"));
        return None;
    }
    Some(raw.to_owned())
}

fn parse_prefix(src: &Sources<'_>, errors: &mut Vec<ConfigError>) -> Option<String> {
    let key = "WH_S3_PREFIX";
    let raw = src.raw(key)?;
    if raw.is_empty() {
        return Some(String::new());
    }
    let ok = !raw.starts_with('/')
        && !raw.ends_with('/')
        && raw.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        });
    if !ok {
        errors.push(ConfigError::new(
            key,
            "expected safe slash-separated components",
        ));
        return None;
    }
    Some(raw.to_owned())
}

fn parse_region(src: &Sources<'_>, errors: &mut Vec<ConfigError>) -> Option<String> {
    let key = "WH_S3_REGION";
    let raw = src.raw(key).unwrap_or("auto");
    if raw.is_empty()
        || raw.len() > 64
        || !raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        errors.push(ConfigError::new(key, "expected a region token"));
        return None;
    }
    Some(raw.to_owned())
}

fn parse_ca_file(
    src: &Sources<'_>,
    layout: &Layout,
    errors: &mut Vec<ConfigError>,
) -> Option<PathBuf> {
    let key = "WH_S3_CA_FILE";
    let raw = src.raw(key)?;
    if raw.is_empty() {
        return None;
    }
    let Some(normalized) = normalize_absolute(raw) else {
        errors.push(ConfigError::new(
            key,
            "expected an absolute path without dot components",
        ));
        return None;
    };
    let Some(control) = normalize_absolute(&layout.control_dir().to_string_lossy()) else {
        errors.push(ConfigError::new(key, "invalid control directory"));
        return None;
    };
    if normalized == control || !normalized.starts_with(&control) {
        errors.push(ConfigError::new(key, "must live inside /state/control"));
        return None;
    }
    Some(normalized)
}

fn normalize_absolute(raw: &str) -> Option<PathBuf> {
    let path = Path::new(raw);
    if !path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push("/"),
            Component::Normal(part) => out.push(part),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

fn resolve_vault_env(
    env_pairs: &[(String, String)],
    file_pairs: &[(String, String)],
) -> Result<Vec<(String, String)>, Vec<ConfigError>> {
    let mut errors = Vec::new();
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (key, value) in file_pairs {
        let Some(stripped) = key.strip_prefix("VAULTWARDEN_") else {
            continue;
        };
        let value = value.trim();
        if let Some(err) = validate_child_key(stripped, value) {
            errors.push(err);
            continue;
        }
        if value.is_empty() {
            map.remove(stripped);
        } else {
            map.insert(stripped.to_owned(), value.to_owned());
        }
    }
    for (key, value) in env_pairs {
        let Some(stripped) = key.strip_prefix("VAULTWARDEN_") else {
            continue;
        };
        let value = value.trim();
        if let Some(err) = validate_child_key(stripped, value) {
            errors.push(err);
            continue;
        }
        if value.is_empty() {
            map.remove(stripped);
        } else {
            map.insert(stripped.to_owned(), value.to_owned());
        }
    }
    if errors.is_empty() {
        Ok(map.into_iter().collect())
    } else {
        Err(errors)
    }
}

fn validate_child_key(stripped: &str, value: &str) -> Option<ConfigError> {
    let full = format!("VAULTWARDEN_{stripped}");
    let mut chars = stripped.chars();
    let valid = chars.next().is_some_and(|c| c.is_ascii_uppercase())
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if !valid {
        return Some(ConfigError::new(
            &full,
            "invalid Vaultwarden environment key",
        ));
    }
    if RESERVED_CHILD_KEYS.contains(&stripped) || stripped.starts_with("LD_") {
        return Some(ConfigError::new(&full, "key is reserved by the supervisor"));
    }
    if value.chars().any(char::is_control) {
        return Some(ConfigError::new(
            &full,
            "value contains a control character",
        ));
    }
    None
}
