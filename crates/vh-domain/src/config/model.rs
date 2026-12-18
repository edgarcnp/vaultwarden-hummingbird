//! Configuration value types, errors, and resolved settings.
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::paths::Layout;

use super::schema::schema_def;

/// A secret value whose Debug rendering is always redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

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
    pub(crate) fn new(key: &str, message: impl Into<String>) -> Self {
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

pub(crate) struct Sources<'a> {
    pub(crate) env: BTreeMap<&'a str, &'a str>,
    pub(crate) file: BTreeMap<&'a str, &'a str>,
}

impl<'a> Sources<'a> {
    /// First non-empty value: process env, then file, then schema default.
    pub(crate) fn raw(&self, key: &str) -> Option<&'a str> {
        if let Some(v) = self.env.get(key).filter(|v| !v.is_empty()) {
            return Some(v);
        }
        if let Some(v) = self.file.get(key).filter(|v| !v.is_empty()) {
            return Some(v);
        }
        schema_def(key).and_then(|d| d.default)
    }

    pub(crate) fn present(&self, key: &str) -> bool {
        self.env.get(key).is_some_and(|v| !v.is_empty())
            || self.file.get(key).is_some_and(|v| !v.is_empty())
    }
}

/// Resolved node identity persistence mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeStateMode {
    File,
    Memory,
}

#[derive(Clone, Debug)]
pub struct TailscaleSettings {
    pub(crate) authkey: Option<SecretString>,
    pub(crate) hostname: String,
    pub(crate) serve: bool,
    pub(crate) service: Option<String>,
    pub(crate) state: NodeStateMode,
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

    pub fn state(&self) -> NodeStateMode {
        self.state
    }
}

#[derive(Clone, Debug)]
pub struct S3Settings {
    pub(crate) endpoint: String,
    pub(crate) bucket: String,
    pub(crate) prefix: String,
    pub(crate) access_key: SecretString,
    pub(crate) secret_key: SecretString,
    pub(crate) region: String,
    pub(crate) path_style: bool,
    pub(crate) allow_http: bool,
    pub(crate) ca_file: Option<PathBuf>,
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
    pub(crate) enabled: bool,
    pub(crate) interval: Duration,
    pub(crate) keep: u32,
    pub(crate) restore: bool,
    pub(crate) adopt: bool,
    pub(crate) db_path: PathBuf,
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
#[derive(Clone)]
pub struct Settings {
    pub(crate) layout: Layout,
    pub(crate) gate_port: u16,
    pub(crate) vault_port: u16,
    pub(crate) tailscale: TailscaleSettings,
    pub(crate) s3: Option<S3Settings>,
    pub(crate) sync_interval: Option<Duration>,
    pub(crate) backup: BackupSettings,
    pub(crate) vault_env: Vec<(String, String)>,
    pub(crate) landlock_abi8_fallback: bool,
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

    /// Whether the explicit ABI 8 Landlock fallback is enabled.
    pub fn landlock_abi8_fallback(&self) -> bool {
        self.landlock_abi8_fallback
    }
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_env: Vec<(&str, &str)> = self
            .vault_env
            .iter()
            .map(|(key, _)| (key.as_str(), "[redacted]"))
            .collect();
        f.debug_struct("Settings")
            .field("layout", &self.layout)
            .field("gate_port", &self.gate_port)
            .field("vault_port", &self.vault_port)
            .field("tailscale", &self.tailscale)
            .field("s3", &self.s3)
            .field("sync_interval", &self.sync_interval)
            .field("backup", &self.backup)
            .field("landlock_abi8_fallback", &self.landlock_abi8_fallback)
            .field("vault_env", &redacted_env)
            .finish()
    }
}
