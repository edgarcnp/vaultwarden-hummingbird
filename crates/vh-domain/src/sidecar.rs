//! Generic versioned line-set codec for supervisor sidecars.
use std::collections::BTreeSet;
use std::fmt;

use crate::paths::RelativePath;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodecError {
    pub line: usize,
    pub message: String,
}

impl CodecError {
    pub fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for CodecError {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathSet {
    paths: BTreeSet<RelativePath>,
}

impl PathSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: RelativePath) -> bool {
        self.paths.insert(path)
    }

    pub fn remove(&mut self, path: &RelativePath) -> bool {
        self.paths.remove(path)
    }

    pub fn contains(&self, path: &RelativePath) -> bool {
        self.paths.contains(path)
    }

    pub fn iter(&self) -> impl Iterator<Item = &RelativePath> {
        self.paths.iter()
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    pub fn encode(&self, header: &str) -> String {
        let mut out = String::new();
        out.push_str(header);
        out.push('\n');
        for path in &self.paths {
            out.push_str(path.as_str());
            out.push('\n');
        }
        out
    }

    pub fn decode(input: &str, header: &str, max_bytes: usize) -> Result<Self, CodecError> {
        if input.len() > max_bytes {
            return Err(CodecError::new(0, "input exceeds byte cap"));
        }
        let mut lines = input.lines();
        match lines.next() {
            Some(first) if first == header => {}
            Some(_) => return Err(CodecError::new(1, "wrong header")),
            None => return Err(CodecError::new(1, "missing header")),
        }
        let mut set = Self::default();
        for (idx, line) in lines.enumerate() {
            let line_no = idx + 2;
            if line.is_empty() {
                return Err(CodecError::new(line_no, "empty line"));
            }
            let path =
                RelativePath::parse(line).map_err(|e| CodecError::new(line_no, e.to_string()))?;
            if !set.insert(path) {
                return Err(CodecError::new(line_no, "duplicate path"));
            }
        }
        Ok(set)
    }
}
