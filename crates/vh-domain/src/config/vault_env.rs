//! Vaultwarden child env merge and reserved-key checks.
use std::collections::BTreeMap;

use super::model::ConfigError;
use super::schema::RESERVED_CHILD_KEYS;

pub(crate) fn resolve_vault_env(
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

pub(crate) fn validate_child_key(stripped: &str, value: &str) -> Option<ConfigError> {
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
