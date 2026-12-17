//! Mapping logical sync paths to descriptor-anchored restore destinations.
use std::path::PathBuf;

use vh_domain::paths::{Layout, RelativePath};
use vh_platform::fs;

pub(crate) struct Destination {
    root: PathBuf,
    parents: Vec<String>,
    pub(crate) final_name: String,
    mode: u32,
}

pub(crate) fn destination(layout: &Layout, path: &RelativePath) -> Result<Destination, String> {
    let parts: Vec<&str> = path.components().collect();
    let (root, rest, mode) = match parts.as_slice() {
        ["vault", rest @ ..] if !rest.is_empty() => {
            (layout.data_root().to_path_buf(), rest.to_vec(), 0o770)
        }
        ["node", "state"] => (layout.node_dir(), vec!["tailscaled.state"], 0o700),
        ["node", "certs", rest @ ..] if !rest.is_empty() => {
            let mut components = Vec::with_capacity(rest.len() + 1);
            components.push("certs");
            components.extend_from_slice(rest);
            (layout.node_dir(), components, 0o700)
        }
        _ => return Err(format!("manifest path not mapped: {path}")),
    };
    let Some((last, parents)) = rest.split_last() else {
        return Err(format!("manifest path not mapped: {path}"));
    };
    Ok(Destination {
        root,
        parents: parents.iter().map(|s| (*s).to_owned()).collect(),
        final_name: (*last).to_owned(),
        mode,
    })
}

pub(crate) fn prepare_parent(dest: &Destination) -> Result<std::os::fd::OwnedFd, String> {
    fs::ensure_root_dir(&dest.root, dest.mode).map_err(|e| e.to_string())?;
    let parents: Vec<&str> = dest.parents.iter().map(String::as_str).collect();
    fs::open_dir_beneath(&dest.root, &parents, dest.mode).map_err(|e| e.to_string())
}
