//! Pure config resolution: merge sources, validate, collect errors.
use std::collections::BTreeMap;
use std::time::Duration;

use crate::paths::Layout;

use super::model::{
    BackupSettings, ConfigError, NodeStateMode, S3Settings, SecretString, Settings, Sources,
    TailscaleSettings,
};
use super::schema::{Kind, PROCESS_ONLY_KEYS, S3_KEYS, schema_def};
use super::validate::*;
use super::vault_env::resolve_vault_env;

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
        .map(SecretString::new);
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
        let access =
            parse_required_text(&src, "WH_S3_ACCESS_KEY", &mut errors).map(SecretString::new);
        let secret =
            parse_required_text(&src, "WH_S3_SECRET_KEY", &mut errors).map(SecretString::new);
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
