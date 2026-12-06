//! Prepare the supervisor-only state volume: `/state` (2710), the
//! tailscaled-writable `/state/tailscale` tree (2770), its cert directory,
//! and the `tailscale-state -> tailscale` link. This is current-layout
//! preparation, not a data migration: volumes created before the v1.2 split
//! are not supported.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use nix::unistd::{Gid, chown, geteuid};

use crate::config::{SUPERVISOR_STATE, SUPERVISOR_UID, TAILSCALE_GID};
use crate::util::log;

/// A recursive chmod is one-time; refuse a pathological tree rather than
/// spend an unbounded boot on it.
const MAX_ENTRIES: u64 = 2_000_000;
/// Bound on the recursive mode walks. The vault and tailscaled control the
/// trees; a depth this large is pathological and must not overflow the boot
/// stack.
const MAX_TREE_DEPTH: usize = 32;

/// Production entry: prepare `/state` under the chosen identity mode.
pub fn prepare_state(single_uid: bool) -> bool {
    prepare_state_at(Path::new(SUPERVISOR_STATE), single_uid)
}

/// [`prepare_state`] with an explicit root (tests use scratch directories).
pub(super) fn prepare_state_at(state: &Path, single_uid: bool) -> bool {
    let group = tailscale_group(single_uid);
    if let Err(e) = ensure_state_dir(state, group) {
        log::err(&format!(
            "layout: cannot prepare the supervisor state volume {}: {e}",
            log::sanitize(&state.to_string_lossy())
        ));
        return false;
    }
    let dir = state.join("tailscale");
    if let Err(e) = ensure_dir_group(&dir, group) {
        log::err(&format!(
            "layout: cannot prepare {}: {e}",
            log::sanitize(&dir.to_string_lossy())
        ));
        return false;
    }
    // The cert tree is created up front (setgid, group tailscale) so a
    // restored cert inherits the group tailscaled reads.
    if let Err(e) = ensure_dir_group(&dir.join("certs"), group) {
        log::err(&format!(
            "layout: cannot prepare {}: {e}",
            log::sanitize(&dir.join("certs").to_string_lossy())
        ));
        return false;
    }
    if !ensure_state_link(state) {
        return false;
    }
    // A completed image or volume mode change still needs its modes
    // enforced. The walk is best-effort: tailscaled owns some files and
    // creates them 0600, and the supervisor must not fail the boot over a
    // mode it cannot change (it reads them through CAP_DAC_READ_SEARCH).
    fix_tailscale_modes(&dir, group);
    true
}

/// The production state volume and the tests share one rule: in the image
/// the group is the fixed `tailscale` gid; in a developer test run the
/// current gid is the only one the user may assign. Single-uid mode always
/// uses the current gid: a foreign group needs CAP_CHOWN/CAP_SETGID.
fn tailscale_group_for(single_uid: bool, euid: u32, egid: u32) -> u32 {
    if single_uid || (euid != SUPERVISOR_UID && euid != 0) {
        egid
    } else {
        TAILSCALE_GID
    }
}

/// [`tailscale_group_for`] for the running process.
fn tailscale_group(single_uid: bool) -> u32 {
    tailscale_group_for(
        single_uid,
        geteuid().as_raw(),
        nix::unistd::getegid().as_raw(),
    )
}

/// Prepare `/state`: owner supervisor, the chosen group, mode 2710 (owner
/// rwx, group traverse, setgid for the subtree). The group is set first:
/// the setgid bit survives chmod only when the caller belongs to the group
/// (single-uid mode has no `CAP_FSETID`).
fn ensure_state_dir(dir: &Path, group: u32) -> std::io::Result<()> {
    ensure_private_dir(dir)?;
    set_group(dir, group)?;
    set_dir(dir, 0o2710)
}

/// Set `path`'s group, mapping the nix error into `std::io`.
fn set_group(path: &Path, group: u32) -> std::io::Result<()> {
    chown(path, None, Some(Gid::from_raw(group)))
        .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
}

/// Create `dir` privately, then set the chosen group and mode 2770. Group
/// first: the setgid bit needs the caller to belong to the group.
fn ensure_dir_group(dir: &Path, group: u32) -> std::io::Result<()> {
    ensure_private_dir(dir)?;
    set_group(dir, group)?;
    set_dir(dir, 0o2770)
}

/// Ensure `/state/tailscale-state -> tailscale` exists and names that target.
/// tailscaled is given the link so it cannot chmod the real, supervisor-owned
/// tree to 0700 — it would fall back to an in-memory state store.
fn ensure_state_link(state: &Path) -> bool {
    let link = state.join("tailscale-state");
    let target = Path::new("tailscale");
    match fs::symlink_metadata(&link) {
        Ok(meta) if meta.file_type().is_symlink() => match fs::read_link(&link) {
            Ok(dest) if dest == target => true,
            Ok(dest) => {
                log::err(&format!(
                    "layout: {} points at {}, expected tailscale; refusing to use it",
                    log::sanitize(&link.to_string_lossy()),
                    log::sanitize(&dest.to_string_lossy())
                ));
                false
            }
            Err(e) => {
                log::err(&format!(
                    "layout: cannot read the state link {}: {e}",
                    log::sanitize(&link.to_string_lossy())
                ));
                false
            }
        },
        Ok(_) => {
            log::err(&format!(
                "layout: {} exists but is not a symlink; refusing to use it",
                log::sanitize(&link.to_string_lossy())
            ));
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match std::os::unix::fs::symlink(target, &link) {
                Ok(()) => true,
                Err(e) => {
                    log::err(&format!(
                        "layout: cannot create the state link {}: {e}",
                        log::sanitize(&link.to_string_lossy())
                    ));
                    false
                }
            }
        }
        Err(e) => {
            log::err(&format!(
                "layout: cannot inspect the state link {}: {e}",
                log::sanitize(&link.to_string_lossy())
            ));
            false
        }
    }
}

/// Enforce 2770/660 and the group on the tailscaled-writable tree, removing
/// symlinks rather than following them. Best-effort and bounded: a mode the
/// supervisor cannot change is not a boot failure.
fn fix_tailscale_modes(dir: &Path, group: u32) {
    let mut budget = MAX_ENTRIES;
    fix_tailscale_modes_at(dir, group, 0, &mut budget);
}

/// Walk one directory level, enforcing modes within the entry and depth budgets.
fn fix_tailscale_modes_at(dir: &Path, group: u32, depth: usize, budget: &mut u64) {
    if depth > MAX_TREE_DEPTH {
        log::err(&format!(
            "layout: {} is deeper than {MAX_TREE_DEPTH} levels; leaving its modes alone",
            log::sanitize(&dir.to_string_lossy())
        ));
        return;
    }
    fix_owned_path(dir, 0o2770, group);
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            log::err(&format!(
                "layout: cannot read {}: {e}",
                log::sanitize(&dir.to_string_lossy())
            ));
            return;
        }
    };
    for entry in entries.flatten() {
        if *budget == 0 {
            log::err(&format!(
                "layout: more than {MAX_ENTRIES} entries under {}; leaving the rest alone",
                log::sanitize(&dir.to_string_lossy())
            ));
            return;
        }
        *budget -= 1;
        let path = entry.path();
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(e) => {
                log::err(&format!(
                    "layout: cannot classify {}: {e}",
                    log::sanitize(&path.to_string_lossy())
                ));
                continue;
            }
        };
        if kind.is_symlink() {
            let _ = fs::remove_file(&path);
        } else if kind.is_dir() {
            fix_tailscale_modes_at(&path, group, depth + 1, budget);
        } else if kind.is_file() {
            fix_owned_path(&path, 0o660, group);
        }
    }
}

/// Set mode and group only on a path this process owns (or as root): tailscaled
/// creates its own files 0600 under its uid, and the supervisor must leave
/// those alone, reading them through `CAP_DAC_READ_SEARCH`.
fn fix_owned_path(path: &Path, mode: u32, group: u32) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let euid = geteuid();
    if !euid.is_root() && meta.uid() != euid.as_raw() {
        return;
    }
    if let Err(e) = set_group(path, group) {
        log::err(&format!(
            "layout: cannot set the group of {}: {e}",
            log::sanitize(&path.to_string_lossy())
        ));
        return;
    }
    if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
        log::err(&format!(
            "layout: cannot set the mode of {}: {e}",
            log::sanitize(&path.to_string_lossy())
        ));
    }
}

/// Create `dir` if missing and force 0700; an existing non-directory is an error.
fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a real directory",
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir_all(dir)?,
        Err(e) => return Err(e),
    }
    set_dir(dir, 0o700)
}

/// Set `dir`'s mode exactly.
fn set_dir(dir: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))
}

#[cfg(test)]
mod tests {
    //! State-volume preparation tests over scratch roots.

    use std::path::{Path, PathBuf};

    use super::*;
    use crate::config::SUPERVISOR_GID;

    /// A fresh scratch state root under the temp dir.
    fn scratch(name: &str) -> PathBuf {
        let state =
            std::env::temp_dir().join(format!("vw-sup-state-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        state
    }

    /// The permission bits of `path`.
    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// In single-uid mode the layout must use the supervisor's own group;
    /// a foreign group would require CAP_CHOWN/CAP_SETGID, which the mode
    /// does not have.
    #[test]
    fn single_uid_mode_uses_the_supervisor_group() {
        assert_eq!(
            tailscale_group_for(true, SUPERVISOR_UID, SUPERVISOR_GID),
            SUPERVISOR_GID
        );
        assert_eq!(
            tailscale_group_for(false, SUPERVISOR_UID, SUPERVISOR_GID),
            TAILSCALE_GID
        );
        assert_eq!(tailscale_group_for(false, 0, SUPERVISOR_GID), TAILSCALE_GID);
        // a developer run keeps the only group it may assign
        assert_eq!(tailscale_group_for(false, 1000, 1000), 1000);
    }

    /// The current layout is prepared in place: private modes, the
    /// tailscaled tree and cert directory, and the state link.
    #[test]
    fn prepares_the_state_tree_and_link() {
        let state = scratch("tree");
        assert!(prepare_state_at(&state, true));
        assert_eq!(mode(&state), 0o710);
        assert_eq!(mode(&state.join("tailscale")), 0o770);
        assert_eq!(mode(&state.join("tailscale/certs")), 0o770);
        assert_eq!(
            fs::read_link(state.join("tailscale-state")).unwrap(),
            PathBuf::from("tailscale")
        );
        // Idempotent: a second boot must not disturb the prepared tree.
        assert!(prepare_state_at(&state, true));
        let _ = fs::remove_dir_all(&state);
    }

    /// A link that points somewhere else is refused instead of followed.
    #[test]
    fn a_foreign_state_link_is_refused() {
        use std::os::unix::fs::symlink;

        let state = scratch("link");
        fs::create_dir_all(&state).unwrap();
        symlink("evil", state.join("tailscale-state")).unwrap();
        assert!(!prepare_state_at(&state, true));
        let _ = fs::remove_dir_all(&state);
    }

    /// A non-directory where `/state` belongs is a failed boot, not a
    /// directory to replace.
    #[test]
    fn a_non_directory_state_root_is_refused() {
        let state = scratch("file");
        fs::write(&state, b"not a directory").unwrap();
        assert!(!prepare_state_at(&state, true));
        let _ = fs::remove_dir_all(&state);
    }
}
