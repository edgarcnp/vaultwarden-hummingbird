//! Supervisor entrypoint: container boot or one-shot health check.

use std::ffi::OsString;
use std::sync::Arc;

use nix::sys::stat::{Mode as UmaskMode, umask};
use vh_app::config_plan;
use vh_app::gate;
use vh_app::supervise::{Programs, Supervisor, SupervisorDeps, Timeouts};
use vh_domain::paths::Layout;
use vh_domain::ports::ObjectStore;
use vh_domain::time::Clock;
use vh_platform::clock::SystemClock;
use vh_platform::process::SystemProcessHost;
use vh_platform::s3::S3Store;
use vh_platform::signals::forward_stop_signals;

const USAGE: &str = "usage: vh-supervisor [--healthcheck]";

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Boot,
    Healthcheck,
}

fn parse_args(args: &mut impl Iterator<Item = OsString>) -> Result<Mode, String> {
    let Some(first) = args.next() else {
        return Ok(Mode::Boot);
    };
    let Some(first) = first.to_str() else {
        return Err(format!("arguments must be valid UTF-8; {USAGE}"));
    };
    match first {
        "--healthcheck" => match args.next() {
            Some(extra) => Err(format!(
                "unexpected argument {extra:?} after --healthcheck; {USAGE}"
            )),
            None => Ok(Mode::Healthcheck),
        },
        other => Err(format!("unknown argument {other:?}; {USAGE}")),
    }
}

fn log(message: &str) {
    eprintln!("supervisor: {message}");
}

fn main() {
    umask(UmaskMode::from_bits_truncate(0o007));
    let mut args = std::env::args_os();
    let _program = args.next();
    let code = match parse_args(&mut args) {
        Ok(Mode::Healthcheck) => healthcheck(),
        Ok(Mode::Boot) => boot(),
        Err(error) => {
            log(&format!("{error}; refusing to start"));
            2
        }
    };
    std::process::exit(code);
}

fn healthcheck() -> i32 {
    let layout = Layout::container();
    let plan = match config_plan::load(&layout) {
        Ok(plan) => plan,
        Err(error) => {
            log(&format!(
                "healthcheck: configuration could not be resolved: {error}"
            ));
            return 1;
        }
    };
    if gate::healthcheck(plan.settings().gate_port()) {
        0
    } else {
        log("healthcheck: the gate did not answer healthy (gate not bound, or vaultwarden down)");
        1
    }
}

fn boot() -> i32 {
    let layout = Layout::container();
    let settings = match config_plan::load(&layout) {
        Ok(plan) => plan.into_settings(),
        Err(error) => {
            log(&format!("configuration could not be resolved: {error}"));
            return 1;
        }
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let store: Option<Arc<dyn ObjectStore>> = match settings.s3() {
        Some(s3) => match S3Store::new(s3, Arc::clone(&clock)) {
            Ok(store) => Some(Arc::new(store)),
            Err(error) => {
                log(&format!("cannot initialise S3 store: {error}"));
                return 1;
            }
        },
        None => None,
    };
    let deps = SupervisorDeps {
        host: Arc::new(SystemProcessHost),
        store,
        clock,
        programs: Programs::default(),
        timeouts: Timeouts::default(),
    };
    let supervisor = match Supervisor::new(settings, deps) {
        Ok(supervisor) => supervisor,
        Err(error) => {
            log(&format!("cannot create supervisor: {error}"));
            return 1;
        }
    };
    let stop = supervisor.stop_handle();
    let signal_stop = stop.clone();
    if let Err(error) = forward_stop_signals(move || signal_stop.stop()) {
        log(&format!("cannot install signal handling: {error}"));
        return 1;
    }
    supervisor.run()
}
