//! Strict env-file syntax parser.
use std::collections::BTreeSet;

use super::model::FileError;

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
