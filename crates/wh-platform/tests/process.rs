use std::collections::BTreeMap;
use std::time::Duration;

use wh_domain::process::{ProcessHost, ProcessSpec, Signal, WaitOutcome};
use wh_platform::process::SystemProcessHost;

fn spec(program: &str, args: &[&str]) -> ProcessSpec {
    ProcessSpec {
        program: program.to_string(),
        args: args.iter().map(|s| s.to_string()).collect(),
        env: BTreeMap::new(),
        uid: None,
        gid: None,
        groups: Vec::new(),
        stdout_path: None,
    }
}

#[test]
fn spawn_waits_and_reports_exit_code() {
    let host = SystemProcessHost;
    let mut child = host
        .spawn(&spec("/bin/sh", &["-c", "exit 7"]))
        .expect("spawn");
    match child.wait(Duration::from_secs(5)) {
        WaitOutcome::Exited(status) => {
            assert_eq!(status.code, Some(7));
            assert_eq!(status.signal, None);
            assert!(!status.success());
        }
        other => panic!("unexpected {other:?}"),
    }
    // Repeated wait returns the cached verdict.
    assert!(matches!(
        child.wait(Duration::from_millis(10)),
        WaitOutcome::Exited(_)
    ));
}

#[test]
fn wait_times_out_while_child_is_still_running() {
    let host = SystemProcessHost;
    let mut child = host
        .spawn(&spec("/bin/sh", &["-c", "sleep 30"]))
        .expect("spawn");
    assert_eq!(child.wait(Duration::from_millis(50)), WaitOutcome::TimedOut);
    let _ = child.signal(Signal::Kill);
    assert!(matches!(
        child.wait(Duration::from_secs(5)),
        WaitOutcome::Exited(_)
    ));
}

#[test]
fn signal_terminates_the_child_process_group() {
    let host = SystemProcessHost;
    let mut child = host
        .spawn(&spec("/bin/sh", &["-c", "sleep 30 & wait"]))
        .expect("spawn");
    assert!(matches!(
        child.wait(Duration::from_millis(100)),
        WaitOutcome::TimedOut
    ));
    child.signal(Signal::Term).expect("signal");
    match child.wait(Duration::from_secs(5)) {
        WaitOutcome::Exited(status) => {
            assert!(
                status.success() == false,
                "terminated child must not report success"
            );
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn spawn_clears_inherited_env_and_grants_only_spec_env() {
    let host = SystemProcessHost;
    let mut s = spec("/bin/sh", &["-c", "printf '%s' \"$ONLY|$HOME\""]);
    s.env.insert("ONLY".into(), "yes".into());
    let out_path = std::env::temp_dir().join(format!(
        "wh-proc-env-{}-{:?}.out",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&out_path);
    s.stdout_path = Some(out_path.clone());
    let mut child = host.spawn(&s).expect("spawn");
    assert!(matches!(
        child.wait(Duration::from_secs(5)),
        WaitOutcome::Exited(status) if status.success()
    ));
    let out = std::fs::read_to_string(&out_path).unwrap();
    assert_eq!(out, "yes|");
    let _ = std::fs::remove_file(&out_path);
}

#[test]
fn spawn_sets_no_new_privs_and_unblocks_stop_signals() {
    let host = SystemProcessHost;
    let out_path = std::env::temp_dir().join(format!(
        "wh-proc-nnp-{}-{:?}.out",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&out_path);
    let mut s = spec("/bin/sh", &["-c", "grep NoNewPrivs /proc/self/status"]);
    s.stdout_path = Some(out_path.clone());
    let mut child = host.spawn(&s).expect("spawn");
    assert!(matches!(
        child.wait(Duration::from_secs(5)),
        WaitOutcome::Exited(status) if status.success()
    ));
    let out = std::fs::read_to_string(&out_path).unwrap();
    assert!(out.contains("NoNewPrivs:\t1"), "got {out:?}");
    let _ = std::fs::remove_file(&out_path);

    // Signals blocked by the supervisor must be unblocked in children.
    let mut child = host
        .spawn(&spec("/bin/sh", &["-c", "kill -TERM $$; sleep 5"]))
        .expect("spawn");
    match child.wait(Duration::from_secs(5)) {
        WaitOutcome::Exited(status) => {
            assert_eq!(status.signal, Some(15), "shell should die by SIGTERM");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn missing_program_is_reported_as_spawn_error() {
    let host = SystemProcessHost;
    assert!(host.spawn(&spec("/nonexistent/program", &[])).is_err());
}
