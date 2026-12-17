use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use vh_app::gate::{GateConfig, bind, healthcheck, healthcheck_until, serve_until, serve_with};
use vh_domain::ctx::Cancel;

fn spawn_gate(vault: Option<SocketAddr>, config: GateConfig) -> SocketAddr {
    let listener = bind(0).expect("bind gate");
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || serve_with(listener, vault, config));
    addr
}

fn vault_200() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let mut req = [0u8; 512];
            let _ = conn.read(&mut req);
            let _ = conn.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"status\":\"alive\"}",
            );
        }
    });
    addr
}

fn vault_status(status: &'static str) -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let mut req = [0u8; 512];
            let _ = conn.read(&mut req);
            let _ = conn.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        }
    });
    addr
}

fn roundtrip(addr: SocketAddr, request: &[u8]) -> String {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(request).unwrap();
    let _ = c.shutdown(Shutdown::Write);
    let mut resp = String::new();
    let _ = c.read_to_string(&mut resp);
    resp
}

fn gate_cfg() -> GateConfig {
    GateConfig::default()
}

#[test]
fn alive_answers_200_only_with_bare_status_when_vault_is_healthy() {
    let gate = spawn_gate(Some(vault_200()), gate_cfg());
    let resp = roundtrip(gate, b"GET /alive HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(
        resp,
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
}

#[test]
fn alive_answers_503_when_vault_is_down_or_not_2xx() {
    for vault in [None, Some(vault_status("500 Internal Server Error"))] {
        let gate = spawn_gate(vault, gate_cfg());
        let resp = roundtrip(gate, b"GET /alive HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(
            resp,
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "{vault:?}"
        );
    }
}

#[test]
fn alive_accepts_query_and_absolute_form_targets() {
    let gate = spawn_gate(Some(vault_200()), gate_cfg());
    for req in [
        &b"GET /alive?probe=1 HTTP/1.1\r\n\r\n"[..],
        b"GET http://0.0.0.0:8080/alive HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET https://host.tailnet.ts.net/alive?probe=1 HTTP/1.1\r\n\r\n",
    ] {
        let resp = roundtrip(gate, req);
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{req:?} -> {resp}");
    }
}

#[test]
fn denied_methods_paths_and_malformed_requests_answer_403() {
    let vault = vault_status("200 OK");
    let gate = spawn_gate(Some(vault), gate_cfg());
    for req in [
        &b"HEAD /alive HTTP/1.1\r\n\r\n"[..],
        b"POST /alive HTTP/1.1\r\n\r\n",
        b"get /alive HTTP/1.1\r\n\r\n",
        b"OPTIONS * HTTP/1.1\r\n\r\n",
        b"CONNECT host:443 HTTP/1.1\r\n\r\n",
        b"GET http://alive.example.com/ HTTP/1.1\r\n\r\n",
        b"GET http://host:8080/aliveat HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\n\r\n",
        b"GET /api/accounts/prelogin HTTP/1.1\r\n\r\n",
        b"GET /alive/../api HTTP/1.1\r\n\r\n",
        b"GET /alivex HTTP/1.1\r\n\r\n",
        b"GET /alive/ HTTP/1.1\r\n\r\n",
        b"",
        b"not-a-request",
        b"\xff\xfe garbage",
    ] {
        let resp = roundtrip(gate, req);
        assert_eq!(
            resp, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "{req:?}"
        );
    }
}

#[test]
fn silent_and_trickled_heads_are_denied_at_the_budget() {
    let config = GateConfig {
        head_budget: Duration::from_millis(300),
        ..gate_cfg()
    };
    let gate = spawn_gate(None, config);
    // Silent connection must be denied when the whole-head budget expires.
    let mut silent = TcpStream::connect(gate).unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let start = Instant::now();
    let mut resp = String::new();
    let _ = silent.read_to_string(&mut resp);
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp:?}");
    assert!(start.elapsed() < Duration::from_secs(3));

    // Trickle bytes always inside a per-read timeout but past the total budget.
    let mut c = TcpStream::connect(gate).unwrap();
    let start = Instant::now();
    for _ in 0..3 {
        if c.write_all(b"G").is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut resp = String::new();
    let _ = c.read_to_string(&mut resp);
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp:?}");
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn healthcheck_probes_the_gate_chain_and_rejects_port_zero() {
    let healthy_gate = spawn_gate(Some(vault_200()), gate_cfg());
    assert!(healthcheck_until(healthy_gate, Duration::from_secs(2)));
    let down_gate = spawn_gate(Some(vault_status("500 Internal Server Error")), gate_cfg());
    assert!(!healthcheck_until(down_gate, Duration::from_millis(300)));
    assert!(!healthcheck(0));
}

#[test]
fn liveness_cache_coalesces_concurrent_probes_and_expires() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (started_tx, started_rx) = mpsc::channel();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let vault = listener.local_addr().unwrap();
    let hits_v = Arc::clone(&hits);
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let n = hits_v.fetch_add(1, Ordering::SeqCst);
            let mut req = [0u8; 512];
            let _ = conn.read(&mut req);
            if n == 0 {
                let _ = started_tx.send(());
                std::thread::sleep(Duration::from_millis(150));
            }
            let _ = conn
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let config = GateConfig {
        cache_ttl: Duration::from_millis(120),
        ..GateConfig::default()
    };
    let gate = spawn_gate(Some(vault), config);
    let first = std::thread::spawn(move || roundtrip(gate, b"GET /alive HTTP/1.1\r\n\r\n"));
    started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("vault probe started");
    let mut waiters = Vec::new();
    for _ in 0..7 {
        waiters.push(std::thread::spawn(move || {
            roundtrip(gate, b"GET /alive HTTP/1.1\r\n\r\n")
        }));
    }
    assert!(first.join().unwrap().starts_with("HTTP/1.1 200 OK"));
    for w in waiters {
        assert!(w.join().unwrap().starts_with("HTTP/1.1 200 OK"));
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "single-flight shared verdict"
    );

    let cached = roundtrip(gate, b"GET /alive HTTP/1.1\r\n\r\n");
    assert!(cached.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(hits.load(Ordering::SeqCst), 1, "fresh cache hit");
    std::thread::sleep(Duration::from_millis(200));
    let refreshed = roundtrip(gate, b"GET /alive HTTP/1.1\r\n\r\n");
    assert!(refreshed.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(hits.load(Ordering::SeqCst), 2, "expired cache reprobes");
}

#[test]
fn gate_stops_on_cancel_and_releases_the_listener() {
    let listener = bind(0).expect("bind gate");
    let port = listener.local_addr().unwrap().port();
    let cancel = Cancel::new();
    let worker_cancel = cancel.clone();
    let join = std::thread::spawn(move || {
        serve_until(listener, None, GateConfig::default(), &worker_cancel)
    });
    cancel.cancel();
    join.join().expect("gate thread");
    let rebound = bind(port).expect("cancel must release the gate port");
    drop(rebound);
}
