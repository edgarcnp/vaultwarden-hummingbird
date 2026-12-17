//! Identity-scoped sidecars for sync: incomplete, repair, and missing grace.
use std::collections::BTreeMap;

use vh_domain::ctx::Ctx;
use vh_domain::paths::{Layout, RelativePath, is_allowed};
use vh_domain::sidecar::PathSet;
use vh_domain::time::Timestamp;
use vh_platform::fs;

use crate::sidecar_io::{read_optional, write_if_changed};

const SIDECAR_MAX_BYTES: usize = 4 * 1024 * 1024;
const INCOMPLETE_HEADER: &str = "vh-incomplete-v1";
const REPAIR_HEADER: &str = "vh-repair-v1";

#[derive(Debug, Default)]
pub struct SyncSidecars {
    pub incomplete: PathSet,
    pub repair: PathSet,
    pub missing: BTreeMap<RelativePath, Timestamp>,
}

impl SyncSidecars {
    pub fn load(layout: &Layout, id: &str) -> Result<Self, String> {
        let dir = layout.sidecars_dir();
        let incomplete = load_set(
            &dir.join(format!("incomplete-{id}.set")),
            INCOMPLETE_HEADER,
            "incomplete",
        )?;
        let repair = load_set(
            &dir.join(format!("repair-{id}.set")),
            REPAIR_HEADER,
            "repair",
        )?;
        let missing = load_missing(&dir.join(format!("missing-{id}.json")))?;
        Ok(Self {
            incomplete,
            repair,
            missing,
        })
    }

    pub fn save(&self, layout: &Layout, id: &str, ctx: &Ctx) -> Result<(), String> {
        ctx.check()
            .map_err(|_| "sidecar save aborted".to_string())?;
        let dir = layout.sidecars_dir();
        fs::ensure_dir(&dir, 0o700).map_err(|e| format!("cannot create sidecar dir: {e}"))?;
        write_if_changed(
            &dir.join(format!("incomplete-{id}.set")),
            self.incomplete.encode(INCOMPLETE_HEADER).as_bytes(),
        )?;
        write_if_changed(
            &dir.join(format!("repair-{id}.set")),
            self.repair.encode(REPAIR_HEADER).as_bytes(),
        )?;
        let missing_json = encode_missing(&self.missing)?;
        write_if_changed(&dir.join(format!("missing-{id}.json")), &missing_json)?;
        Ok(())
    }
}

fn load_set(path: &std::path::Path, header: &str, name: &str) -> Result<PathSet, String> {
    let Some(bytes) = read_optional(path, SIDECAR_MAX_BYTES)? else {
        return Ok(PathSet::new());
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{name} sidecar is not UTF-8"))?;
    PathSet::decode(text, header, SIDECAR_MAX_BYTES)
        .map_err(|e| format!("invalid {name} sidecar: {e}"))
}

fn load_missing(path: &std::path::Path) -> Result<BTreeMap<RelativePath, Timestamp>, String> {
    let Some(bytes) = read_optional(path, SIDECAR_MAX_BYTES)? else {
        return Ok(BTreeMap::new());
    };
    let raw: BTreeMap<String, u64> =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid missing sidecar: {e}"))?;
    let canonical = serde_json::to_vec(&raw)
        .map_err(|e| format!("cannot canonicalize missing sidecar: {e}"))?;
    if canonical != bytes {
        return Err("missing sidecar is not canonical JSON".into());
    }
    let mut out = BTreeMap::new();
    for (path, ts) in raw {
        let rel = RelativePath::parse(&path)
            .map_err(|e| format!("invalid path in missing sidecar: {e}"))?;
        if !is_allowed(&rel) {
            return Err(format!(
                "path in missing sidecar is outside the allowlist: {path}"
            ));
        }
        out.insert(rel, Timestamp::from_unix(ts));
    }
    Ok(out)
}

fn encode_missing(map: &BTreeMap<RelativePath, Timestamp>) -> Result<Vec<u8>, String> {
    let mut raw: BTreeMap<String, u64> = BTreeMap::new();
    for (path, ts) in map {
        raw.insert(path.as_str().to_owned(), ts.as_unix());
    }
    serde_json::to_vec(&raw).map_err(|e| format!("cannot encode missing sidecar: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn temp_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vh-missing-sidecar-{name}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_file(&dir);
        dir
    }

    #[test]
    fn missing_sidecar_round_trips_canonical_json_and_rejects_noncanonical_or_unsafe_entries() {
        let path = temp_path("valid");
        let mut map = BTreeMap::new();
        map.insert(
            RelativePath::parse("vault/attachments/a").unwrap(),
            Timestamp::from_unix(123),
        );
        let encoded = encode_missing(&map).unwrap();
        std::fs::write(&path, &encoded).unwrap();
        assert_eq!(load_missing(&path).unwrap(), map);

        for bad in [
            br#"{"vault/attachments/a": 123, "vault/attachments/a": 123}"#.to_vec(),
            br#"{ "vault/attachments/a": 123 }"#.to_vec(),
            br#"{"vault/config.json": 123}"#.to_vec(),
            br#"{"vault/db.sqlite3": 123}"#.to_vec(),
            br#"["vault/config.json"]"#.to_vec(),
            br#"{"vault/attachments/a": -1}"#.to_vec(),
        ] {
            std::fs::write(&path, &bad).unwrap();
            assert!(
                load_missing(&path).is_err(),
                "accepted non-strict missing sidecar: {}",
                String::from_utf8_lossy(&bad)
            );
        }
        let _ = std::fs::remove_file(&path);
    }
}
