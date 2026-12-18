use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use vh_domain::process::{PathAllow, ProcessHost, ProcessSpec, Signal, WaitOutcome};
use vh_platform::process::SystemProcessHost;

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn base_allow() -> Vec<PathAllow> {
    vec![
        PathAllow::read("/usr"),
        PathAllow::read("/bin"),
        PathAllow::read("/sbin"),
        PathAllow::read("/lib"),
        PathAllow::read("/lib64"),
        PathAllow::read("/etc"),
        PathAllow::read("/proc/self"),
        PathAllow::read_write("/dev"),
    ]
}

fn spec(program: &str, args: &[&str]) -> ProcessSpec {
    ProcessSpec {
        program: program.to_string(),
        args: args.iter().map(|s| s.to_string()).collect(),
        env: BTreeMap::new(),
        fs_allow: base_allow(),
        stdout_path: None,
        landlock_abi8_fallback: false,
        deny_unix_sockets: false,
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-proc-{}-{}-{}",
        name,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cat(allow: Vec<PathAllow>, path: &Path) -> WaitOutcome {
    let host = SystemProcessHost;
    let mut s = spec(
        "/bin/sh",
        &["-c", "cat \"$1\" 2>/dev/null", "sh", path.to_str().unwrap()],
    );
    s.fs_allow = allow;
    let child = host.spawn(&s).expect("spawn");
    child.wait(Duration::from_secs(5))
}

fn exited(status: WaitOutcome) -> vh_domain::process::ExitStatus {
    match status {
        WaitOutcome::Exited(status) => status,
        other => panic!("unexpected {other:?}"),
    }
}

const MIN_LANDLOCK_ABI: i64 = 9;

fn host_landlock_abi() -> i64 {
    // LANDLOCK_CREATE_RULESET_VERSION == 1; returns the ABI or -errno.
    let rc = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_landlock_create_ruleset,
            std::ptr::null::<nix::libc::c_void>(),
            0usize,
            1u32,
        )
    };
    if rc < 0 { 0 } else { rc as i64 }
}

fn should_ci_best_effort_skip(abi: i64, ci: bool) -> bool {
    ci && abi < MIN_LANDLOCK_ABI
}

fn ci_best_effort_skip(test: &str) -> bool {
    let ci = matches!(std::env::var("CI").as_deref(), Ok("true") | Ok("1"));
    let abi = host_landlock_abi();
    if !should_ci_best_effort_skip(abi, ci) {
        return false;
    }
    eprintln!("SKIP {test}: host Landlock ABI {abi} < {MIN_LANDLOCK_ABI} (CI best-effort)");
    true
}

#[test]
fn ci_best_effort_skips_only_below_abi_nine() {
    assert!(should_ci_best_effort_skip(8, true));
    assert!(!should_ci_best_effort_skip(9, true));
    assert!(!should_ci_best_effort_skip(11, true));
    assert!(!should_ci_best_effort_skip(8, false));
}

#[test]
fn spawn_enforces_landlock_abi_nine_or_fails_closed() {
    let abi = host_landlock_abi();
    let host = SystemProcessHost;
    let result = host.spawn(&spec("/bin/sh", &["-c", "exit 0"]));
    if abi >= MIN_LANDLOCK_ABI {
        let child = result.expect("spawn");
        assert!(matches!(
            child.wait(Duration::from_secs(5)),
            WaitOutcome::Exited(status) if status.success()
        ));
    } else {
        let err = match result {
            Err(err) => err,
            Ok(_) => panic!("spawn must fail closed below Landlock ABI 9"),
        };
        let msg = format!("{err:?}");
        assert!(msg.contains("Landlock"), "unexpected spawn error: {msg}");
        eprintln!("Landlock ABI {abi} < {MIN_LANDLOCK_ABI}: verified fail-closed refusal");
    }
}

#[test]
fn spawn_waits_and_reports_exit_code() {
    if ci_best_effort_skip("spawn_waits_and_reports_exit_code") {
        return;
    }
    let host = SystemProcessHost;
    let child = host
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
    assert!(matches!(
        child.wait(Duration::from_millis(10)),
        WaitOutcome::Exited(_)
    ));
}

#[test]
fn wait_times_out_while_child_is_still_running() {
    if ci_best_effort_skip("wait_times_out_while_child_is_still_running") {
        return;
    }
    let host = SystemProcessHost;
    let child = host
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
    if ci_best_effort_skip("signal_terminates_the_child_process_group") {
        return;
    }
    let host = SystemProcessHost;
    let child = host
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
                !status.success(),
                "terminated child must not report success"
            );
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn spawn_clears_inherited_env_and_grants_only_spec_env() {
    if ci_best_effort_skip("spawn_clears_inherited_env_and_grants_only_spec_env") {
        return;
    }
    let host = SystemProcessHost;
    let mut s = spec("/bin/sh", &["-c", "printf '%s' \"$ONLY|$HOME\""]);
    s.env.insert("ONLY".into(), "yes".into());
    let out_path = std::env::temp_dir().join(format!(
        "vh-proc-env-{}-{:?}.out",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&out_path);
    s.stdout_path = Some(out_path.clone());
    let child = host.spawn(&s).expect("spawn");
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
    if ci_best_effort_skip("spawn_sets_no_new_privs_and_unblocks_stop_signals") {
        return;
    }
    let host = SystemProcessHost;
    let out_path = std::env::temp_dir().join(format!(
        "vh-proc-nnp-{}-{:?}.out",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&out_path);
    let mut s = spec("/bin/sh", &["-c", "grep NoNewPrivs /proc/self/status"]);
    s.stdout_path = Some(out_path.clone());
    let child = host.spawn(&s).expect("spawn");
    assert!(matches!(
        child.wait(Duration::from_secs(5)),
        WaitOutcome::Exited(status) if status.success()
    ));
    let out = std::fs::read_to_string(&out_path).unwrap();
    assert!(out.contains("NoNewPrivs:\t1"), "got {out:?}");
    let _ = std::fs::remove_file(&out_path);

    // Signals blocked by the supervisor must be unblocked in children.
    let child = host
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
    if ci_best_effort_skip("missing_program_is_reported_as_spawn_error") {
        return;
    }
    let host = SystemProcessHost;
    assert!(host.spawn(&spec("/nonexistent/program", &[])).is_err());
}

#[test]
fn allowlist_denies_proc_entries_outside_self() {
    if ci_best_effort_skip("allowlist_denies_proc_entries_outside_self") {
        return;
    }
    let parent = std::process::id().to_string();
    let host = SystemProcessHost;
    let s = spec(
        "/bin/sh",
        &[
            "-c",
            "cat \"/proc/$1/environ\" >/dev/null 2>&1",
            "sh",
            &parent,
        ],
    );
    let status = exited(host.spawn(&s).expect("spawn").wait(Duration::from_secs(5)));
    assert!(
        !status.success(),
        "child must not read another process's /proc entry"
    );
}

#[test]
fn allowlist_permits_reads_only_under_allowed_roots() {
    if ci_best_effort_skip("allowlist_permits_reads_only_under_allowed_roots") {
        return;
    }
    let root = scratch("allow-list");
    let allowed = root.join("allowed");
    let denied = root.join("denied");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&denied).unwrap();
    let ok = allowed.join("ok.txt");
    let secret = denied.join("secret.txt");
    std::fs::write(&ok, "ok").unwrap();
    std::fs::write(&secret, "secret").unwrap();
    let link = allowed.join("link");
    std::os::unix::fs::symlink(&secret, &link).unwrap();

    let mut allow = base_allow();
    allow.push(PathAllow::read(&allowed));
    assert!(
        exited(run_cat(allow.clone(), &ok)).success(),
        "allowed file"
    );
    assert!(
        !exited(run_cat(allow.clone(), &secret)).success(),
        "denied sibling directory"
    );
    assert!(
        !exited(run_cat(allow, &link)).success(),
        "symlink escape to denied target"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn file_allowlist_rule_grants_only_that_file() {
    if ci_best_effort_skip("file_allowlist_rule_grants_only_that_file") {
        return;
    }
    let root = scratch("allow-file");
    let allowed = root.join("allowed");
    std::fs::create_dir_all(&allowed).unwrap();
    let ok = allowed.join("ok.txt");
    let sibling = allowed.join("sibling.txt");
    std::fs::write(&ok, "ok").unwrap();
    std::fs::write(&sibling, "sibling").unwrap();

    let mut allow = base_allow();
    allow.push(PathAllow::read(&ok));
    assert!(
        exited(run_cat(allow.clone(), &ok)).success(),
        "allowed file"
    );
    assert!(
        !exited(run_cat(allow, &sibling)).success(),
        "sibling file must stay denied"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn write_allowlist_allows_creation_only_in_writable_roots() {
    if ci_best_effort_skip("write_allowlist_allows_creation_only_in_writable_roots") {
        return;
    }
    let root = scratch("allow-write");
    let writable = root.join("writable");
    let denied = root.join("denied");
    std::fs::create_dir_all(&writable).unwrap();
    std::fs::create_dir_all(&denied).unwrap();
    let host = SystemProcessHost;
    let script = "if printf x > \"$1/out\" 2>/dev/null; then exit 0; else exit 3; fi";

    let mut allow = base_allow();
    allow.push(PathAllow::read_write(&writable));
    let mut s = spec("/bin/sh", &["-c", script, "sh", writable.to_str().unwrap()]);
    s.fs_allow = allow.clone();
    let child = host.spawn(&s).expect("spawn");
    assert!(exited(child.wait(Duration::from_secs(5))).success());
    assert_eq!(std::fs::read(writable.join("out")).unwrap(), b"x");

    let mut s = spec("/bin/sh", &["-c", script, "sh", denied.to_str().unwrap()]);
    s.fs_allow = allow;
    let child = host.spawn(&s).expect("spawn");
    assert_eq!(
        exited(child.wait(Duration::from_secs(5))).code,
        Some(3),
        "write outside allowlist must fail"
    );
    assert!(!denied.join("out").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn sandboxed_child_cannot_signal_a_sibling_outside_its_domain() {
    if ci_best_effort_skip("sandboxed_child_cannot_signal_a_sibling_outside_its_domain") {
        return;
    }
    let mut sibling = std::process::Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .spawn()
        .expect("spawn unsandboxed sibling");
    let pid = sibling.id().to_string();
    let host = SystemProcessHost;
    let child = host
        .spawn(&spec("/bin/sh", &["-c", "kill -TERM \"$1\"", "sh", &pid]))
        .expect("spawn sandboxed child");
    let status = exited(child.wait(Duration::from_secs(5)));
    assert!(
        !status.success(),
        "signal to a process outside the Landlock domain must be denied"
    );
    assert!(
        sibling.try_wait().unwrap().is_none(),
        "sibling must still be running"
    );
    let _ = sibling.kill();
    let _ = sibling.wait();
}

#[test]
fn signaling_an_exited_child_is_a_noop() {
    if ci_best_effort_skip("signaling_an_exited_child_is_a_noop") {
        return;
    }
    let host = SystemProcessHost;
    let child = host
        .spawn(&spec("/bin/sh", &["-c", "exit 0"]))
        .expect("spawn");
    assert!(matches!(
        child.wait(Duration::from_secs(5)),
        WaitOutcome::Exited(status) if status.success()
    ));
    child
        .signal(Signal::Term)
        .expect("signal after exit must not error or target a reused pid");
}

#[test]
fn seccomp_probe_helper() {
    let Ok(mode) = std::env::var("VH_SECCOMP_PROBE") else {
        return;
    };
    let last_errno = || std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    match mode.as_str() {
        "deny" => {
            let fd = unsafe {
                nix::libc::socket(
                    nix::libc::AF_UNIX,
                    nix::libc::SOCK_STREAM | nix::libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert_eq!(fd, -1, "AF_UNIX socket creation must be denied");
            assert_eq!(last_errno(), nix::libc::EPERM);
            let mut pair = [-1i32; 2];
            let rc = unsafe {
                nix::libc::socketpair(
                    nix::libc::AF_UNIX,
                    nix::libc::SOCK_STREAM,
                    0,
                    pair.as_mut_ptr(),
                )
            };
            assert_eq!(
                rc, 0,
                "Tokio-style AF_UNIX SOCK_STREAM socketpair must be allowed"
            );
            unsafe {
                nix::libc::close(pair[0]);
                nix::libc::close(pair[1]);
            }
            let mut pair = [-1i32; 2];
            let rc = unsafe {
                nix::libc::socketpair(
                    nix::libc::AF_UNIX,
                    nix::libc::SOCK_STREAM | nix::libc::SOCK_CLOEXEC | nix::libc::SOCK_NONBLOCK,
                    0,
                    pair.as_mut_ptr(),
                )
            };
            assert_eq!(
                rc, 0,
                "flagged AF_UNIX SOCK_STREAM socketpair must be allowed"
            );
            unsafe {
                nix::libc::close(pair[0]);
                nix::libc::close(pair[1]);
            }
            let fd = unsafe {
                nix::libc::socket(
                    nix::libc::AF_INET,
                    nix::libc::SOCK_STREAM | nix::libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert!(fd >= 0, "non-AF_UNIX socket creation must stay allowed");
            unsafe { nix::libc::close(fd) };
            for kind in [nix::libc::SOCK_DGRAM, nix::libc::SOCK_SEQPACKET] {
                let mut pair = [-1i32; 2];
                let rc = unsafe {
                    nix::libc::socketpair(nix::libc::AF_UNIX, kind, 0, pair.as_mut_ptr())
                };
                assert_eq!(
                    rc, -1,
                    "non-stream AF_UNIX socketpair type {kind} must be denied"
                );
                assert_eq!(last_errno(), nix::libc::EPERM);
            }
            let rc = unsafe {
                nix::libc::syscall(
                    nix::libc::SYS_io_uring_setup,
                    0u32,
                    std::ptr::null::<nix::libc::c_void>(),
                )
            };
            assert_eq!(rc, -1, "io_uring_setup must be denied");
            assert_eq!(last_errno(), nix::libc::EPERM);
        }
        "allow" => {
            let fd = unsafe {
                nix::libc::socket(
                    nix::libc::AF_UNIX,
                    nix::libc::SOCK_STREAM | nix::libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert!(fd >= 0, "tailscale-style child must keep AF_UNIX sockets");
            unsafe { nix::libc::close(fd) };
            let mut pair = [-1i32; 2];
            let rc = unsafe {
                nix::libc::socketpair(
                    nix::libc::AF_UNIX,
                    nix::libc::SOCK_STREAM,
                    0,
                    pair.as_mut_ptr(),
                )
            };
            assert_eq!(rc, 0, "tailscale-style child must keep socketpair");
            unsafe {
                nix::libc::close(pair[0]);
                nix::libc::close(pair[1]);
            }
        }
        other => panic!("unexpected seccomp probe mode {other}"),
    }
}

fn seccomp_probe_policy(mode: &str, fallback: bool, deny: bool) -> vh_domain::process::ExitStatus {
    let exe = std::env::current_exe().expect("current exe");
    let mut allow = base_allow();
    allow.push(PathAllow::read(&exe));
    let mut s = spec(
        exe.to_str().expect("exe path"),
        &["--exact", "seccomp_probe_helper", "--nocapture"],
    );
    s.fs_allow = allow;
    s.landlock_abi8_fallback = fallback;
    s.deny_unix_sockets = deny;
    s.env
        .insert("VH_SECCOMP_PROBE".to_string(), mode.to_string());
    let host = SystemProcessHost;
    let child = host.spawn(&s).expect("spawn seccomp probe");
    exited(child.wait(Duration::from_secs(10)))
}

#[test]
fn abi8_fallback_spawns_with_vaultwarden_unix_socket_denial() {
    let abi = host_landlock_abi();
    if abi < 8 {
        eprintln!(
            "SKIP abi8_fallback_spawns_with_vaultwarden_unix_socket_denial: host ABI {abi} < 8"
        );
        return;
    }
    let denied = seccomp_probe_policy("deny", true, true);
    assert!(
        denied.success(),
        "vaultwarden-style child under ABI8 fallback must fail closed on AF_UNIX sockets"
    );
    let allowed = seccomp_probe_policy("allow", true, false);
    assert!(
        allowed.success(),
        "tailscale-style child under ABI8 fallback must keep AF_UNIX sockets"
    );
}
