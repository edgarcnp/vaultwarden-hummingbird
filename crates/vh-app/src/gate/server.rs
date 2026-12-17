//! Exposed-port listener: admission cap, whole-head budget, one response shape.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use vh_domain::ctx::Cancel;

use super::limiter::Limiter;
use super::liveness::Liveness;

const REQ_CAP: usize = 2048;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const VAULT_DOWN: (&str, &str) = ("503", "Service Unavailable");

#[derive(Clone, Debug)]
pub struct GateConfig {
    pub max_handlers: usize,
    pub head_budget: Duration,
    pub probe_timeout: Duration,
    pub cache_ttl: Duration,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            max_handlers: 32,
            head_budget: Duration::from_secs(5),
            probe_timeout: Duration::from_secs(2),
            cache_ttl: Duration::from_secs(2),
        }
    }
}

pub fn bind(port: u16) -> std::io::Result<TcpListener> {
    if dual_stack_wildcard()
        && let Ok(listener) = TcpListener::bind(("::", port))
    {
        return Ok(listener);
    }
    TcpListener::bind(("0.0.0.0", port))
}

fn dual_stack_wildcard() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only")
        .map(|value| value.trim() == "0")
        .unwrap_or(false)
}

pub fn serve(listener: TcpListener, vault: Option<SocketAddr>) {
    serve_with(listener, vault, GateConfig::default());
}

pub fn serve_with(listener: TcpListener, vault: Option<SocketAddr>, config: GateConfig) {
    serve_until(listener, vault, config, &Cancel::new());
}

pub fn serve_until(
    listener: TcpListener,
    vault: Option<SocketAddr>,
    config: GateConfig,
    cancel: &Cancel,
) {
    if let Err(err) = listener.set_nonblocking(true) {
        eprintln!("gate: cannot set listener nonblocking: {err}");
        return;
    }
    let limiter = Arc::new(Limiter::new(config.max_handlers));
    let live = Arc::new(Liveness::new(vault, config.cache_ttl, config.probe_timeout));
    let head_budget = config.head_budget;
    while !cancel.is_cancelled() {
        match listener.accept() {
            Ok((stream, _)) => {
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                match limiter.try_acquire() {
                    Some(permit) => {
                        let live = Arc::clone(&live);
                        if std::thread::Builder::new()
                            .spawn(move || {
                                handle_with(stream, &live, head_budget);
                                drop(permit);
                            })
                            .is_err()
                        {
                            std::thread::sleep(ACCEPT_BACKOFF);
                        }
                    }
                    None => reject(stream),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::Interrupted || is_per_connection(&err) => {}
            Err(_) => std::thread::sleep(ACCEPT_BACKOFF),
        }
    }
}

fn reject(mut stream: TcpStream) {
    respond(&mut stream, VAULT_DOWN.0, VAULT_DOWN.1);
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn respond(stream: &mut TcpStream, code: &str, text: &str) {
    let _ = write!(
        stream,
        "HTTP/1.1 {code} {text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
}

pub(super) fn handle_with(mut stream: TcpStream, live: &Liveness, budget: Duration) {
    let start = Instant::now();
    let remaining = || budget.saturating_sub(start.elapsed());
    let mut buf = [0u8; REQ_CAP];
    let mut used = 0usize;
    let line = loop {
        if let Some(pos) = buf[..used].iter().position(|&b| b == b'\n') {
            break line_of(&buf[..pos]);
        }
        if used == buf.len() {
            break String::new();
        }
        let left = remaining();
        if left.is_zero() {
            break String::new();
        }
        if stream.set_read_timeout(Some(left)).is_err() {
            return;
        }
        match stream.read(&mut buf[used..]) {
            Ok(0) => break line_of(&buf[..used]),
            Ok(n) => used += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break String::new();
            }
            Err(_) => return,
        }
    };
    let mut parts = line.split_whitespace();
    let alive = parts.next() == Some("GET")
        && parts
            .next()
            .map(target_path)
            .and_then(|target| target.split('?').next())
            .is_some_and(|path| path == "/alive");
    let (code, text) = if !alive {
        ("403", "Forbidden")
    } else if live.alive() {
        ("200", "OK")
    } else {
        VAULT_DOWN
    };
    respond(&mut stream, code, text);
}

fn line_of(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes)
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

fn is_per_connection(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted
    )
}

fn target_path(target: &str) -> &str {
    let rest = match target.split_once("://") {
        Some((_, rest)) => rest,
        None => return target,
    };
    match rest.find('/') {
        Some(index) => &rest[index..],
        None => "",
    }
}
