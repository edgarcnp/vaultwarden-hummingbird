//! Configuration loading and runtime validation plan.
//!
//! Reads the fixed env file, merges process environment over it, resolves the
//! pure settings schema, then verifies runtime resources (identity source and
//! CA bundle) without performing network or process effects.
use std::fmt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use vh_domain::config::{ConfigError, FileError, NodeStateMode, Settings, parse_env_file, resolve};
use vh_domain::paths::Layout;
use vh_platform::fs::{self, FsError};

const ENV_FILE_MAX_BYTES: usize = 1024 * 1024;
const CA_MAX_BYTES: usize = 1024 * 1024;
const STATE_MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct ConfigPlan {
    settings: Settings,
}

impl ConfigPlan {
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn into_settings(self) -> Settings {
        self.settings
    }
}

#[derive(Clone, Debug)]
pub enum PlanError {
    Env(String),
    EnvFile(String),
    Parse(Vec<FileError>),
    Resolve(Vec<ConfigError>),
    Runtime(Vec<String>),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanError::Env(msg) => write!(f, "{msg}"),
            PlanError::EnvFile(msg) => write!(f, "env file: {msg}"),
            PlanError::Parse(errors) => write_errors(f, errors.iter().map(ToString::to_string)),
            PlanError::Resolve(errors) => write_errors(f, errors.iter().map(ToString::to_string)),
            PlanError::Runtime(errors) => write_errors(f, errors.iter().cloned()),
        }
    }
}

fn write_errors(f: &mut fmt::Formatter<'_>, iter: impl Iterator<Item = String>) -> fmt::Result {
    let mut first = true;
    for msg in iter {
        if !first {
            f.write_str("; ")?;
        }
        first = false;
        f.write_str(&msg)?;
    }
    if first {
        f.write_str("configuration error")?;
    }
    Ok(())
}

impl std::error::Error for PlanError {}

/// Production load: fixed env file plus the real process environment.
pub fn load(layout: &Layout) -> Result<ConfigPlan, PlanError> {
    let env = process_env()?;
    load_with(layout, &env)
}

/// Testable load: fixed env file at layout.env_file() plus explicit env pairs.
pub fn load_with(layout: &Layout, env_pairs: &[(String, String)]) -> Result<ConfigPlan, PlanError> {
    let file_pairs = read_env_file(layout)?;
    let settings = resolve(env_pairs, &file_pairs, layout.clone()).map_err(PlanError::Resolve)?;
    let runtime_errors = validate_runtime(&settings);
    if !runtime_errors.is_empty() {
        return Err(PlanError::Runtime(runtime_errors));
    }
    Ok(ConfigPlan { settings })
}

fn process_env() -> Result<Vec<(String, String)>, PlanError> {
    let mut out = Vec::new();
    for (key, value) in std::env::vars_os() {
        let Some(key) = key.to_str() else {
            continue;
        };
        if !key.starts_with("VH_") && !key.starts_with("VAULTWARDEN_") {
            continue;
        }
        let value = value
            .into_string()
            .map_err(|_| PlanError::Env(format!("{key}: value is not valid UTF-8")))?;
        out.push((key.to_owned(), value));
    }
    Ok(out)
}

fn read_env_file(layout: &Layout) -> Result<Vec<(String, String)>, PlanError> {
    let path = layout.env_file();
    let bytes = match fs::read_capped_anchored(&path, ENV_FILE_MAX_BYTES) {
        Ok(bytes) => bytes,
        Err(FsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(PlanError::EnvFile(e.to_string())),
    };
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && let Some(warning) = env_file_mode_warning(meta.permissions().mode(), meta.uid())
    {
        eprintln!("{warning}");
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| PlanError::EnvFile("file is not valid UTF-8".into()))?;
    parse_env_file(text).map_err(PlanError::Parse)
}

/// Warn, never refuse, when the env file grants other-user permissions.
/// The file is mounted by the operator and rootless bind mounts may not be
/// chownable to the container uid; logging makes the exposure visible.
fn env_file_mode_warning(mode: u32, owner_uid: u32) -> Option<String> {
    let mode = mode & 0o777;
    if mode & 0o007 != 0 {
        Some(format!(
            "config: env file is mode {mode:03o} (owner uid {owner_uid}), accessible to other users; prefer 0600 or 0640"
        ))
    } else {
        None
    }
}

fn validate_runtime(settings: &Settings) -> Vec<String> {
    let mut errors = Vec::new();
    let layout = settings.layout();
    let ts = settings.tailscale();
    let state_file = layout.node_state_file();
    if ts.state() == NodeStateMode::File
        && let Ok(meta) = std::fs::symlink_metadata(&state_file)
        && (!meta.file_type().is_file() || meta.file_type().is_symlink())
    {
        errors.push("VH_TAILSCALE_STATE: state file path is not a regular file".into());
    }
    let file_identity = ts.state() == NodeStateMode::File && state_has_identity(&state_file);
    let sync_with_file_state = ts.state() == NodeStateMode::File && settings.s3().is_some();
    if ts.authkey().is_none() && !file_identity && !sync_with_file_state {
        errors.push(
            "VH_TAILSCALE_AUTHKEY: no identity source: set an auth key, keep a valid local Tailscale state file, or configure S3 state sync with file state".into(),
        );
    }
    if let Some(s3) = settings.s3()
        && let Some(ca) = s3.ca_file()
    {
        match fs::read_capped_anchored(ca, CA_MAX_BYTES) {
            Ok(bytes) => {
                if !bytes
                    .windows(b"-----BEGIN CERTIFICATE-----".len())
                    .any(|window| window == b"-----BEGIN CERTIFICATE-----")
                {
                    errors.push("VH_S3_CA_FILE: file does not contain a PEM certificate".into());
                }
            }
            Err(e) => errors.push(format!("VH_S3_CA_FILE: cannot read CA bundle: {e}")),
        }
    }
    errors
}

fn state_has_identity(path: &std::path::Path) -> bool {
    let bytes = match fs::read_capped_anchored(path, STATE_MAX_BYTES) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    let Some(encoded) = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|value| value.get("_machinekey").cloned())
        .and_then(|value| value.as_str().map(str::to_owned))
    else {
        return false;
    };
    decode_base64(&encoded).is_some_and(|key| !key.is_empty())
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut seen_pad = false;
    for &byte in bytes {
        if byte == b'=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return None;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    let pad = bytes.iter().filter(|&&b| b == b'=').count();
    if pad > 2 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_file_mode_warning_flags_other_user_bits_only() {
        assert!(env_file_mode_warning(0o600, 65532).is_none());
        assert!(env_file_mode_warning(0o640, 65532).is_none());
        let warning = env_file_mode_warning(0o644, 1000).expect("world-readable warns");
        assert!(warning.contains("644"), "{warning}");
        assert!(warning.contains("0600"), "{warning}");
        assert!(env_file_mode_warning(0o604, 1000).is_some());
        assert!(env_file_mode_warning(0o601, 1000).is_some());
    }
}
