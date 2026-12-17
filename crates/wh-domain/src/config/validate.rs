//! Field validators for specific schema kinds.
use std::path::{Component, Path, PathBuf};

use crate::paths::Layout;

use super::model::{ConfigError, Sources};

pub(crate) fn parse_optional(
    src: &Sources<'_>,
    key: &str,
    errors: &mut Vec<ConfigError>,
) -> Option<String> {
    let raw = src.raw(key)?;
    if raw.chars().any(char::is_control) {
        errors.push(ConfigError::new(key, "value contains a control character"));
        return None;
    }
    Some(raw.to_owned())
}

pub(crate) fn parse_required_text(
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

pub(crate) fn parse_hostname(
    src: &Sources<'_>,
    key: &str,
    errors: &mut Vec<ConfigError>,
) -> Option<String> {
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

pub(crate) fn parse_service(
    src: &Sources<'_>,
    key: &str,
    errors: &mut Vec<ConfigError>,
) -> Option<String> {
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

pub(crate) fn parse_endpoint(
    src: &Sources<'_>,
    allow_http: bool,
    errors: &mut Vec<ConfigError>,
) -> Option<String> {
    let key = "VH_S3_ENDPOINT";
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
            "plain HTTP requires VH_S3_ALLOW_HTTP=true",
        ));
        return None;
    }
    Some(raw.to_owned())
}

pub(crate) fn valid_port(port: &str) -> bool {
    matches!(port.parse::<u16>(), Ok(1..=u16::MAX))
}

pub(crate) fn parse_bucket(src: &Sources<'_>, errors: &mut Vec<ConfigError>) -> Option<String> {
    let key = "VH_S3_BUCKET";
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

pub(crate) fn parse_prefix(src: &Sources<'_>, errors: &mut Vec<ConfigError>) -> Option<String> {
    let key = "VH_S3_PREFIX";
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

pub(crate) fn parse_region(src: &Sources<'_>, errors: &mut Vec<ConfigError>) -> Option<String> {
    let key = "VH_S3_REGION";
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

pub(crate) fn parse_ca_file(
    src: &Sources<'_>,
    layout: &Layout,
    errors: &mut Vec<ConfigError>,
) -> Option<PathBuf> {
    let key = "VH_S3_CA_FILE";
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

pub(crate) fn normalize_absolute(raw: &str) -> Option<PathBuf> {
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
