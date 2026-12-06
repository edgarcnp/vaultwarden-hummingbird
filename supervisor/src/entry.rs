//! The container entrypoint: boot the supervisor, or run the one-shot health
//! check. Probe modes live in the separate `supervisor-probe` binary.

use std::ffi::OsString;

use nix::sys::stat::{Mode as UmaskMode, umask};

use crate::config::Config;
use crate::runtime::gate_healthcheck;
use crate::util::log;

/// Run the supervisor or the health check, depending on argv.
pub fn run() -> ! {
    // Everything the supervisor creates under /data is shared with the
    // vault through the data group (the vault runs a different UID). 0o007
    // makes new files 0660 and directories 0770; explicit modes still
    // override this (state sidecars are 0600, staging is 0700).
    umask(UmaskMode::from_bits_truncate(0o007));

    let mut args = std::env::args_os();
    let _program = args.next();
    let mode = match parse_args(&mut args) {
        Ok(mode) => mode,
        Err(e) => {
            log::err(&format!("{e}; refusing to start"));
            std::process::exit(2);
        }
    };
    match mode {
        Mode::Boot => crate::boot::run(),
        Mode::Healthcheck => healthcheck(),
    }
}

/// One-shot `--healthcheck` mode: exit 0 iff the gate chain answers 2xx.
/// Runs before any boot side effect; config resolution is a pure read, so
/// the probe targets exactly the port the running supervisor binds. A
/// failed check logs one line, so a health-driven restart loop is
/// diagnosable from the container logs.
fn healthcheck() -> ! {
    let healthy = match Config::from_env() {
        Some(cfg) => {
            if gate_healthcheck(cfg.port) {
                true
            } else {
                log::err(
                    "healthcheck: the gate did not answer healthy (gate not bound, or \
                     vaultwarden down)",
                );
                false
            }
        }
        None => {
            log::err("healthcheck: configuration could not be resolved");
            false
        }
    };
    std::process::exit(if healthy { 0 } else { 1 });
}

/// The exact invocation modes of the entrypoint. Anything else is refused
/// with exit 2: a typo in the health-check command must never start a full
/// supervisor in the health-check process.
#[derive(Debug, PartialEq, Eq)]
enum Mode {
    /// Normal container start.
    Boot,
    /// One-shot gate/vault health probe.
    Healthcheck,
}

/// The accepted command line, for the refusal message.
const USAGE: &str = "usage: entrypoint [--healthcheck]";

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

/// Parse argv (without the program name) into one exact [`Mode`].
fn parse_args(args: &mut impl Iterator<Item = OsString>) -> Result<Mode, String> {
    let Some(first) = args.next() else {
        return Ok(Mode::Boot);
    };
    let Some(first) = first.to_str().map(str::to_string) else {
        return Err(format!("arguments must be valid UTF-8; {USAGE}"));
    };
    match first.as_str() {
        "--healthcheck" => {
            no_more(args, &first)?;
            Ok(Mode::Healthcheck)
        }
        other => Err(format!(
            "unknown argument '{}'; {USAGE}",
            log::sanitize(other)
        )),
    }
}

#[cfg(test)]
mod tests {
    //! The entrypoint accepts boot and the health check; probe modes are
    //! rejected so they can only run from the separate probe binary.

    use super::{Mode, parse_args};

    /// Parse a slice of string arguments (without argv[0]).
    fn parse(args: &[&str]) -> Result<Mode, String> {
        let mut args = args.iter().map(std::ffi::OsString::from);
        parse_args(&mut args)
    }

    #[test]
    fn no_arguments_boots_the_supervisor() {
        assert_eq!(parse(&[]), Ok(Mode::Boot));
    }

    #[test]
    fn the_healthcheck_mode_parses() {
        assert_eq!(parse(&["--healthcheck"]), Ok(Mode::Healthcheck));
    }

    #[test]
    fn probes_and_unknown_arguments_refuse_the_start() {
        for args in [
            &["--security-probe"][..],
            &["--security-probe-child", "65533", "65532"][..],
            &["--tailscaled-probe-child", "/state", "/data", "/write"][..],
            &["--healthcheck", "extra"][..],
            &["--healthchek"][..],
            &["boot"][..],
        ] {
            assert!(
                parse(args).is_err(),
                "{args:?} must be refused by the entrypoint"
            );
        }
    }
}
