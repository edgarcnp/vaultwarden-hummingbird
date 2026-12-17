//! Lineage sidecar codec and continuity verdict.
use crate::sidecar::{CodecError, strict_lines};

pub const LINEAGE_HEADER: &str = "vh-lineage-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineageVerdict {
    Proceed,
    Refuse,
}

/// A node may push only when it owns the bucket's newest generation.
pub fn verdict(known: Option<u64>, latest: Option<u64>) -> LineageVerdict {
    match latest {
        None | Some(0) => LineageVerdict::Proceed,
        Some(newest) => match known {
            Some(k) if k >= newest => LineageVerdict::Proceed,
            _ => LineageVerdict::Refuse,
        },
    }
}

pub fn encode_lineage(generation: u64) -> String {
    format!("{LINEAGE_HEADER}\n{generation}\n")
}

pub fn decode_lineage(input: &str, max_bytes: usize) -> Result<u64, CodecError> {
    if input.len() > max_bytes {
        return Err(CodecError::new(0, "lineage sidecar exceeds byte cap"));
    }
    let lines = strict_lines(input)?;
    match lines.first().copied() {
        Some(first) if first == LINEAGE_HEADER => {}
        Some(_) => return Err(CodecError::new(1, "wrong lineage header")),
        None => return Err(CodecError::new(1, "missing lineage header")),
    }
    let Some(line) = lines.get(1).copied() else {
        return Err(CodecError::new(2, "missing lineage generation"));
    };
    let generation = line
        .parse::<u64>()
        .map_err(|_| CodecError::new(2, "invalid lineage generation"))?;
    if lines.len() > 2 {
        return Err(CodecError::new(3, "unexpected extra lineage line"));
    }
    Ok(generation)
}
