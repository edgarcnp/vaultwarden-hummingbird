use std::ffi::OsString;
use std::net::TcpListener;
use std::os::unix::ffi::OsStringExt;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

fn binary() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wh-supervisor"));
    cmd.env_clear();
    cmd
}

fn run_args(args: &[OsString]) -> Output {
    binary().args(args).output().expect("run supervisor binary")
}

fn run_str_args(args: &[&str]) -> Output {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    run_args(&args)
}

#[test]
fn unknown_and_extra_arguments_exit_2_with_usage() {
    for args in [
        &["--bogus"][..],
        &["boot"][..],
        &["--healthcheck", "extra"][..],
        &["--healthcheck", "--healthcheck"][..],
    ] {
        let out = run_str_args(args);
        assert_eq!(out.status.code(), Some(2), "args {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("usage: wh-supervisor"), "{stderr}");
    }
}

#[test]
fn non_utf8_argument_exits_2() {
    let out = run_args(&[OsString::from_vec(vec![0xff, 0xfe])]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage: wh-supervisor"));
}

#[test]
fn boot_exits_1_on_invalid_configuration_before_touching_the_layout() {
    let out = binary()
        .env("VH_TAILSCALE_STATE", "memory")
        .output()
        .expect("run supervisor binary");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("configuration could not be resolved"),
        "{stderr}"
    );
    assert!(stderr.contains("VH_TAILSCALE_AUTHKEY"), "{stderr}");
}

#[test]
fn healthcheck_exits_1_when_configuration_cannot_be_resolved() {
    let out = binary()
        .env("VH_TAILSCALE_STATE", "memory")
        .arg("--healthcheck")
        .output()
        .expect("run healthcheck");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("VH_TAILSCALE_AUTHKEY"), "{stderr}");
}

#[test]
fn healthcheck_exits_0_when_gate_answers_2xx() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake gate");
    let port = listener.local_addr().unwrap().port();
    let vault_port = if port == 18081 { 18082 } else { 18081 };
    std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            use std::io::{Read, Write};
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf);
            let _ = conn
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let out = binary()
        .env("VH_TAILSCALE_STATE", "memory")
        .env("VH_TAILSCALE_AUTHKEY", "test-auth-key")
        .env("VH_GATE_PORT", port.to_string())
        .env("VH_VAULT_PORT", vault_port.to_string())
        .arg("--healthcheck")
        .output()
        .expect("run healthcheck");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn healthcheck_gives_up_with_exit_1_when_gate_keeps_answering_503() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake gate");
    let port = listener.local_addr().unwrap().port();
    let vault_port = if port == 18081 { 18082 } else { 18081 };
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { break };
            use std::io::{Read, Write};
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let start = Instant::now();
    let out = binary()
        .env("VH_TAILSCALE_STATE", "memory")
        .env("VH_TAILSCALE_AUTHKEY", "test-auth-key")
        .env("VH_GATE_PORT", port.to_string())
        .env("VH_VAULT_PORT", vault_port.to_string())
        .arg("--healthcheck")
        .output()
        .expect("run healthcheck");
    assert_eq!(out.status.code(), Some(1));
    assert!(start.elapsed() >= Duration::from_secs(5));
    assert!(start.elapsed() < Duration::from_secs(12));
}
