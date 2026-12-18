//! Seccomp fallback for the explicit Landlock ABI 8 mode.
//!
//! ABI 8 lacks LANDLOCK_ACCESS_FS_RESOLVE_UNIX, so a child could otherwise
//! connect to pathname UNIX sockets created outside its Landlock domain.
//! Vaultwarden does not need a pathname AF_UNIX socket, so this filter denies
//! socket(AF_UNIX, ...) and io_uring_setup. It permits only AF_UNIX
//! SOCK_STREAM socketpairs for Tokio's internal signal waker; an already
//! connected stream pair cannot connect or send to an external pathname
//! socket. Datagram/seqpacket socketpairs are denied. Tailscaled and the
//! short-lived tailscale CLI retain AF_UNIX for their LocalAPI socket.

use std::io;

use nix::libc;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_CURRENT: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_CURRENT: u32 = 0xC000_00B7;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("seccomp ABI 8 fallback supports only x86_64 and aarch64");

const X32_SYSCALL_BIT: u32 = 0x4000_0000;
const SECCOMP_SET_MODE_FILTER: u32 = 1;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
// seccomp_data.args[i] is a native-endian u64; scalar args are the low 32 bits.
const SECCOMP_DATA_ARG0_OFFSET: u32 = if cfg!(target_endian = "little") {
    16
} else {
    20
};
const SECCOMP_DATA_ARG1_OFFSET: u32 = if cfg!(target_endian = "little") {
    24
} else {
    28
};
const SOCK_TYPE_MASK: u32 = 0x0f;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

const EPERM_RET: u32 = SECCOMP_RET_ERRNO | libc::EPERM as u32;

// Verified offsets:
//   arch match -> 3, mismatch -> 2 (EPERM)
//   x32 bit set -> 18 (EPERM)
//   io_uring_setup -> 18 (EPERM)
//   socket -> 9 (AF_UNIX -> 18, else -> 11 ALLOW)
//   socketpair -> 12 (non-AF_UNIX -> 17 ALLOW; AF_UNIX type mask:
//                      SOCK_STREAM -> 17 ALLOW, else -> 18)
const FILTER: [SockFilter; 19] = [
    stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET),
    jump(BPF_JMP_JEQ_K, AUDIT_ARCH_CURRENT, 1, 0),
    stmt(BPF_RET_K, EPERM_RET),
    stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET),
    jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, 13, 0),
    jump(BPF_JMP_JEQ_K, libc::SYS_io_uring_setup as u32, 12, 0),
    jump(BPF_JMP_JEQ_K, libc::SYS_socket as u32, 2, 0),
    jump(BPF_JMP_JEQ_K, libc::SYS_socketpair as u32, 4, 0),
    stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
    stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARG0_OFFSET),
    jump(BPF_JMP_JEQ_K, libc::AF_UNIX as u32, 7, 0),
    stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
    stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARG0_OFFSET),
    jump(BPF_JMP_JEQ_K, libc::AF_UNIX as u32, 0, 3),
    stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARG1_OFFSET),
    stmt(BPF_ALU_AND_K, SOCK_TYPE_MASK),
    jump(BPF_JMP_JEQ_K, libc::SOCK_STREAM as u32, 0, 1),
    stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
    stmt(BPF_RET_K, EPERM_RET),
];

/// Deny AF_UNIX socket creation and io_uring setup in the calling child.
///
/// Uses only raw syscalls and static data so it is safe in pre_exec after
/// PR_SET_NO_NEW_PRIVS has been set.
pub(crate) fn deny_unix_sockets() -> io::Result<()> {
    let prog = SockFprog {
        len: FILTER.len() as u16,
        filter: FILTER.as_ptr(),
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0u32,
            &prog as *const SockFprog,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
