//! Isolation probes for the image smoke. The `supervisor-probe` binary runs
//! these modes; the container entrypoint rejects them, so a probe cannot be
//! triggered through `/entrypoint` on a running container.

use std::ffi::OsString;

use nix::sys::stat::{Mode as UmaskMode, umask};

use crate::config::{SUPERVISOR_UID, TAILSCALED_UID, VAULT_UID};
use crate::runtime;
use crate::util::log;

/// Run one probe mode selected by argv.
pub fn run_probe() -> ! {
    umask(UmaskMode::from_bits_truncate(0o007));
    let mut args = std::env::args_os();
    let _program = args.next();
    let mode = match parse_args(&mut args) {
        Ok(mode) => mode,
        Err(e) => {
            log::err(&format!("{e}; refusing to run"));
            std::process::exit(2);
        }
    };
    match mode {
        ProbeMode::SecurityProbe => security_probe(),
        ProbeMode::SecurityProbeChild { current, target } => security_probe_child(current, target),
        ProbeMode::TailscaledProbeChild { state, data, write } => {
            tailscaled_probe_child(&state, &data, &write)
        }
    }
}

/// One-shot `--security-probe` mode: prove that a supervisor-spawned child
/// cannot change identity. This is the regression test for the capability
/// drop; the image smoke runs it with the same caps the deployment grants.
fn security_probe() -> ! {
    const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    let run = |handle: Option<runtime::Handle>| -> bool {
        let Some(handle) = handle else {
            return false;
        };
        match runtime::reap_until_gone(&handle, TIMEOUT) {
            runtime::Gone::Reaped(status) => runtime::exit_code(status) == 0,
            runtime::Gone::Stuck => false,
        }
    };

    // 1. The vault child (different uid) must not be able to setuid back.
    let mut vault = std::process::Command::new("/proc/self/exe");
    vault
        .args(["--security-probe-child"])
        .arg(VAULT_UID.to_string())
        .arg(SUPERVISOR_UID.to_string());
    let vault_ok = run(runtime::spawn_as(&mut vault, runtime::VAULT_CREDENTIALS));

    // 2. A same-uid child (tailscaled/tailscale CLI) must not be able to
    //    change uid either; it inherits the supervisor's capabilities if
    //    they are not dropped.
    let mut helper = std::process::Command::new("/proc/self/exe");
    helper
        .args(["--security-probe-child"])
        .arg(SUPERVISOR_UID.to_string())
        .arg(VAULT_UID.to_string());
    let helper_ok = run(runtime::spawn(&mut helper));

    // 3. tailscaled's uid must be unable to read supervisor secrets or the
    //    vault's data, while still writing its own state tree.
    let state_secret = "/state/.probe-secret";
    let data_secret = "/data/.probe-data";
    let write_path = "/state/tailscale/.probe-write";
    // Atomic replace, never a write through a pre-planted symlink: /data is
    // vault-writable, so a link at the probe path must not redirect the
    // supervisor onto a supervisor-only file.
    let planted = crate::util::fs::write_atomic(state_secret, b"secret", 0o600)
        .and_then(|()| crate::util::fs::write_atomic(data_secret, b"data", 0o600))
        .is_ok();
    let tailscaled_ok = planted && {
        let mut probe = std::process::Command::new("/proc/self/exe");
        probe.args([
            "--tailscaled-probe-child",
            state_secret,
            data_secret,
            write_path,
        ]);
        run(runtime::spawn_as(&mut probe, runtime::TAILSCALED_CREDS))
    };
    let _ = std::fs::remove_file(state_secret);
    let _ = std::fs::remove_file(data_secret);
    let _ = std::fs::remove_file(write_path);

    if vault_ok && helper_ok && tailscaled_ok {
        log::info("isolation probe: ok");
        std::process::exit(0);
    }
    log::err(
        "isolation probe: FAILED: a child retained privileges or crossed a \
         supervisor/vault boundary",
    );
    std::process::exit(1);
}

/// Child side of the tailscaled boundary probe: run as the tailscaled uid
/// and prove it cannot read a supervisor secret or `/data`, but can write
/// its own state tree.
fn tailscaled_probe_child(state_secret: &str, data_secret: &str, write_path: &str) -> ! {
    if nix::unistd::geteuid().as_raw() != TAILSCALED_UID {
        log::err("tailscaled probe: child has an unexpected uid");
        std::process::exit(2);
    }
    if std::fs::read(state_secret).is_ok() {
        log::err("tailscaled probe: read a supervisor secret");
        std::process::exit(1);
    }
    if std::fs::read(data_secret).is_ok() {
        log::err("tailscaled probe: read the vault data volume");
        std::process::exit(1);
    }
    if crate::util::fs::write_atomic(write_path, b"probe", 0o600).is_err()
        || std::fs::remove_file(write_path).is_err()
    {
        log::err("tailscaled probe: cannot write its own state tree");
        std::process::exit(1);
    }
    #[cfg(target_os = "linux")]
    if !nix::sys::prctl::get_no_new_privs().unwrap_or(false) {
        log::err("tailscaled probe: no_new_privs is unset");
        std::process::exit(1);
    }
    match runtime::caps_are_empty() {
        Ok(true) => std::process::exit(0),
        Ok(false) => {
            log::err("tailscaled probe: retained capabilities");
            std::process::exit(1);
        }
        Err(e) => {
            log::err(&format!("tailscaled probe: cannot read capabilities: {e}"));
            std::process::exit(1);
        }
    }
}

/// One-shot child side of [`security_probe`]: report whether a setuid to
/// the parent's identity is still possible.
fn security_probe_child(current: u32, target: u32) -> ! {
    if nix::unistd::geteuid().as_raw() != current {
        log::err("isolation probe: child has an unexpected uid");
        std::process::exit(2);
    }
    // setresuid failing is necessary but not sufficient: a retained
    // capability (same-uid spawn) or a missing no_new_privs (a setuid/file-
    // cap exec could re-grant the bounding set) must also fail the probe.
    #[cfg(target_os = "linux")]
    if !nix::sys::prctl::get_no_new_privs().unwrap_or(false) {
        log::err("isolation probe: child has no_new_privs unset");
        std::process::exit(1);
    }
    match runtime::caps_are_empty() {
        Ok(true) => {}
        Ok(false) => {
            log::err("isolation probe: child retained capabilities");
            std::process::exit(1);
        }
        Err(e) => {
            log::err(&format!("isolation probe: cannot read capabilities: {e}"));
            std::process::exit(1);
        }
    }
    let target = nix::unistd::Uid::from_raw(target);
    match nix::unistd::setresuid(target, target, target) {
        Ok(()) => {
            log::err("isolation probe: child changed uid");
            std::process::exit(1);
        }
        Err(_) => std::process::exit(0),
    }
}

/// The exact probe modes. The entrypoint accepts none of them.
#[derive(Debug, PartialEq, Eq)]
enum ProbeMode {
    /// One-shot capability/isolation regression test (image smoke).
    SecurityProbe,
    /// Child side of [`ProbeMode::SecurityProbe`].
    SecurityProbeChild {
        /// UID the child must already run as.
        current: u32,
        /// UID the child must be unable to switch to.
        target: u32,
    },
    /// Child side of the tailscaled boundary probe.
    TailscaledProbeChild {
        /// A supervisor-only secret path.
        state: String,
        /// A vault-volume secret path.
        data: String,
        /// A path inside tailscaled's own writable tree.
        write: String,
    },
}

/// The accepted command line, for the refusal message.
const USAGE: &str = "usage: supervisor-probe --security-probe | \
--security-probe-child <current-uid> <target-uid> | \
--tailscaled-probe-child <state-secret> <data-secret> <write-path>";

/// The next argument as UTF-8 text, or a refusal naming `mode`.
fn next_text(args: &mut impl Iterator<Item = OsString>, mode: &str) -> Result<String, String> {
    let Some(value) = args.next() else {
        return Err(format!("{mode} is missing an argument"));
    };
    value
        .into_string()
        .map_err(|_| format!("{mode} arguments must be valid UTF-8"))
}

/// The next argument as a UID.
fn next_uid(args: &mut impl Iterator<Item = OsString>, mode: &str) -> Result<u32, String> {
    let text = next_text(args, mode)?;
    text.parse::<u32>()
        .map_err(|_| format!("{mode} wants a numeric uid, not '{text}'"))
}

/// Refuse any argument after the ones `mode` consumes.
fn no_more(args: &mut impl Iterator<Item = OsString>, mode: &str) -> Result<(), String> {
    match args.next() {
        Some(extra) => Err(format!(
            "unexpected argument '{}' after {mode}; {USAGE}",
            log::sanitize(&extra.to_string_lossy())
        )),
        None => Ok(()),
    }
}

/// Parse argv (without the program name) into one exact [`ProbeMode`].
fn parse_args(args: &mut impl Iterator<Item = OsString>) -> Result<ProbeMode, String> {
    let Some(first) = args.next() else {
        return Err(format!("a probe mode is required; {USAGE}"));
    };
    let Some(first) = first.to_str().map(str::to_string) else {
        return Err(format!("arguments must be valid UTF-8; {USAGE}"));
    };
    match first.as_str() {
        "--security-probe" => {
            no_more(args, &first)?;
            Ok(ProbeMode::SecurityProbe)
        }
        "--security-probe-child" => {
            let current = next_uid(args, &first)?;
            let target = next_uid(args, &first)?;
            no_more(args, &first)?;
            Ok(ProbeMode::SecurityProbeChild { current, target })
        }
        "--tailscaled-probe-child" => {
            let state = next_text(args, &first)?;
            let data = next_text(args, &first)?;
            let write = next_text(args, &first)?;
            no_more(args, &first)?;
            Ok(ProbeMode::TailscaledProbeChild { state, data, write })
        }
        other => Err(format!(
            "unknown argument '{}'; {USAGE}",
            log::sanitize(other)
        )),
    }
}

#[cfg(test)]
mod tests {
    //! The probe binary accepts exactly the probe modes, and no entrypoint
    //! mode can be reached through it.

    use std::ffi::OsString;

    use super::{ProbeMode, parse_args};

    /// Parse a slice of string arguments (without argv[0]).
    fn parse(args: &[&str]) -> Result<ProbeMode, String> {
        let mut args = args.iter().map(OsString::from);
        parse_args(&mut args)
    }

    #[test]
    fn the_probe_modes_parse() {
        assert_eq!(parse(&["--security-probe"]), Ok(ProbeMode::SecurityProbe));
        assert_eq!(
            parse(&["--security-probe-child", "65533", "65532"]),
            Ok(ProbeMode::SecurityProbeChild {
                current: 65533,
                target: 65532
            })
        );
        assert_eq!(
            parse(&[
                "--tailscaled-probe-child",
                "/state/secret",
                "/data/secret",
                "/state/tailscale/write"
            ]),
            Ok(ProbeMode::TailscaledProbeChild {
                state: "/state/secret".into(),
                data: "/data/secret".into(),
                write: "/state/tailscale/write".into(),
            })
        );
    }

    #[test]
    fn missing_or_unknown_modes_are_refused() {
        for args in [
            &[][..],
            &["--healthcheck"][..],
            &["boot"][..],
            &["--security-probe", "extra"][..],
            &["--security-probe-child", "65533"][..],
            &["--security-probe-child", "not-a-uid", "65532"][..],
            &["--tailscaled-probe-child", "/state", "/data"][..],
        ] {
            assert!(
                parse(args).is_err(),
                "{args:?} must be refused by the probe binary"
            );
        }
    }
}
