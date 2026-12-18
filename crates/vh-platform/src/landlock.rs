//! Landlock filesystem allowlists and IPC scopes for spawned children.
//!
//! The ruleset is built in the parent before fork so errors fail the spawn
//! closed. The child only adds its own `/proc/self` rule and restricts itself
//! in `pre_exec`, using raw syscalls without allocation. ABI 9 or newer is
//! required by default so pathname UNIX sockets are mediated alongside IPC
//! scopes; the explicit ABI 8 fallback relies on seccomp for Vaultwarden.

use std::ffi::CString;
use std::io;
use std::mem::{self, MaybeUninit};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use nix::libc;
use vh_domain::process::{FsAccess, PathAllow};

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const ACCESS_EXECUTE: u64 = 1 << 0;
const ACCESS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_READ_FILE: u64 = 1 << 2;
const ACCESS_READ_DIR: u64 = 1 << 3;
const ACCESS_REFER: u64 = 1 << 13;
const ACCESS_TRUNCATE: u64 = 1 << 14;
const ACCESS_IOCTL_DEV: u64 = 1 << 15;
const ACCESS_RESOLVE_UNIX: u64 = 1 << 16;

const BASE_ACCESS_FS: u64 = (1 << 13) - 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;
const MIN_LANDLOCK_ABI: i64 = 9;
const MIN_LANDLOCK_ABI_FALLBACK: i64 = 8;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

fn abi_supported(abi: i64, allow_abi8: bool) -> bool {
    abi >= MIN_LANDLOCK_ABI || (allow_abi8 && abi >= MIN_LANDLOCK_ABI_FALLBACK)
}

#[derive(Clone, Copy)]
struct Scopes {
    bits: u64,
}

impl Scopes {
    fn for_abi(abi: i64) -> Self {
        let bits = if abi >= 6 {
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        } else {
            0
        };
        Self { bits }
    }
}

// The kernel ABI declares this struct packed.
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[derive(Clone, Copy)]
struct Masks {
    handled: u64,
    dir_read: u64,
    file_read: u64,
    file_write: u64,
}

impl Masks {
    fn for_abi(abi: i64) -> Self {
        let mut handled = BASE_ACCESS_FS;
        if abi >= 2 {
            handled |= ACCESS_REFER;
        }
        if abi >= 3 {
            handled |= ACCESS_TRUNCATE;
        }
        if abi >= 5 {
            handled |= ACCESS_IOCTL_DEV;
        }
        if abi >= 9 {
            handled |= ACCESS_RESOLVE_UNIX;
        }
        let dir_read =
            ACCESS_EXECUTE | ACCESS_READ_FILE | ACCESS_READ_DIR | (handled & ACCESS_RESOLVE_UNIX);
        let file_read = ACCESS_EXECUTE | ACCESS_READ_FILE;
        let file_write = ACCESS_EXECUTE
            | ACCESS_READ_FILE
            | ACCESS_WRITE_FILE
            | (handled & ACCESS_TRUNCATE)
            | (handled & ACCESS_IOCTL_DEV);
        Self {
            handled,
            dir_read,
            file_read,
            file_write,
        }
    }

    fn for_access(&self, access: FsAccess, is_dir: bool) -> u64 {
        match (access, is_dir) {
            (FsAccess::ReadOnly, true) => self.dir_read,
            (FsAccess::ReadOnly, false) => self.file_read,
            (FsAccess::ReadWrite, true) => self.handled,
            (FsAccess::ReadWrite, false) => self.file_write,
        }
    }
}

pub(crate) struct Ruleset {
    fd: OwnedFd,
    proc_self_access: u64,
}

impl Ruleset {
    pub(crate) fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub(crate) fn proc_self_access(&self) -> u64 {
        self.proc_self_access
    }
}

fn abi_version() -> Result<i64, String> {
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if version < 1 {
        let err = io::Error::last_os_error();
        return Err(format!("Landlock unavailable: {err}"));
    }
    Ok(version as i64)
}

pub(crate) fn prepare(allow: &[PathAllow], allow_abi8: bool) -> Result<Ruleset, String> {
    let abi = abi_version()?;
    if !abi_supported(abi, allow_abi8) {
        if allow_abi8 {
            return Err(format!(
                "Landlock ABI {abi} is too old; ABI {MIN_LANDLOCK_ABI_FALLBACK} or newer is required when VH_LANDLOCK_ABI8_FALLBACK is enabled"
            ));
        }
        let hint = if abi == MIN_LANDLOCK_ABI_FALLBACK {
            "; set VH_LANDLOCK_ABI8_FALLBACK=true to allow ABI 8 with Vaultwarden AF_UNIX sockets blocked by seccomp"
        } else {
            ""
        };
        return Err(format!(
            "Landlock ABI {abi} is too old; ABI {MIN_LANDLOCK_ABI} or newer is required for UNIX socket isolation{hint}"
        ));
    }
    let masks = Masks::for_abi(abi);
    let attr = RulesetAttr {
        handled_access_fs: masks.handled,
        handled_access_net: 0,
        scoped: Scopes::for_abi(abi).bits,
    };
    let raw_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    if raw_fd < 0 {
        return Err(format!(
            "cannot create Landlock ruleset: {}",
            io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd as RawFd) };
    set_cloexec(fd.as_raw_fd()).map_err(|e| format!("cannot set ruleset close-on-exec: {e}"))?;

    let mut proc_self_access = 0u64;
    for rule in allow {
        if rule.path == Path::new("/proc/self") {
            proc_self_access |= masks.for_access(rule.access, true);
            continue;
        }
        add_path_rule(fd.as_raw_fd(), &rule.path, rule.access, &masks)
            .map_err(|e| format!("cannot allow {}: {e}", rule.path.display()))?;
    }
    Ok(Ruleset {
        fd,
        proc_self_access,
    })
}

fn set_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn add_path_rule(
    ruleset_fd: RawFd,
    path: &Path,
    access: FsAccess,
    masks: &Masks,
) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let raw = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(err);
    }
    let path_fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let is_dir = fd_is_dir(path_fd.as_raw_fd())?;
    let allowed_access = masks.for_access(access, is_dir);
    add_rule(ruleset_fd, path_fd.as_raw_fd(), allowed_access)
}

fn fd_is_dir(fd: RawFd) -> io::Result<bool> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    let rc = unsafe { libc::fstat(fd, stat.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    Ok((stat.st_mode & libc::S_IFMT) == libc::S_IFDIR)
}

fn add_rule(ruleset_fd: RawFd, parent_fd: RawFd, allowed_access: u64) -> io::Result<()> {
    let attr = PathBeneathAttr {
        allowed_access,
        parent_fd,
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const PathBeneathAttr,
            0u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Restrict the forked child to the prepared ruleset and close its descriptor.
///
/// Only raw syscalls are used so this is safe inside `pre_exec`.
pub(crate) unsafe fn restrict_in_child(ruleset_fd: RawFd, proc_self_access: u64) -> io::Result<()> {
    let result = if proc_self_access != 0 {
        unsafe { add_proc_self_rule(ruleset_fd, proc_self_access) }
    } else {
        Ok(())
    };
    let result = result.and_then(|()| {
        let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    });
    unsafe {
        libc::close(ruleset_fd);
    }
    result
}

unsafe fn add_proc_self_rule(ruleset_fd: RawFd, allowed_access: u64) -> io::Result<()> {
    let raw = unsafe { libc::open(c"/proc/self".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(err);
    }
    let path_fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let is_dir = fd_is_dir(path_fd.as_raw_fd())?;
    let access = if is_dir {
        allowed_access
    } else {
        // /proc/self is normally a directory; keep a file mask if not.
        ACCESS_EXECUTE | ACCESS_READ_FILE
    };
    add_rule(ruleset_fd, path_fd.as_raw_fd(), access)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_device_is_handled_only_when_the_abi_supports_it() {
        assert_eq!(Masks::for_abi(4).handled & ACCESS_IOCTL_DEV, 0);
        let masks = Masks::for_abi(5);
        assert_ne!(masks.handled & ACCESS_IOCTL_DEV, 0);
        assert_ne!(masks.file_write & ACCESS_IOCTL_DEV, 0);
        assert_eq!(masks.dir_read & ACCESS_IOCTL_DEV, 0);
        assert_eq!(masks.file_read & ACCESS_IOCTL_DEV, 0);
    }

    #[test]
    fn unix_socket_mediation_requires_abi_nine_unless_fallback_is_enabled() {
        assert!(!abi_supported(7, false));
        assert!(!abi_supported(7, true));
        assert!(!abi_supported(8, false));
        assert!(abi_supported(8, true));
        assert!(abi_supported(9, false));
        assert!(abi_supported(9, true));
        assert_eq!(Masks::for_abi(8).handled & ACCESS_RESOLVE_UNIX, 0);
        let masks = Masks::for_abi(9);
        assert_ne!(masks.handled & ACCESS_RESOLVE_UNIX, 0);
        assert_ne!(masks.dir_read & ACCESS_RESOLVE_UNIX, 0);
    }

    #[test]
    fn scopes_cover_signal_and_abstract_sockets_from_abi_six() {
        assert_eq!(Scopes::for_abi(5).bits, 0);
        assert_eq!(
            Scopes::for_abi(6).bits,
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        );
        assert_eq!(
            Scopes::for_abi(9).bits,
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        );
    }
}
