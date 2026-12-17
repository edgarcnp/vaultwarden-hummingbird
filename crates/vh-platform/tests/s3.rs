use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use vh_domain::config::resolve;
use vh_domain::content::ContentHash;
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::paths::Layout;
use vh_domain::ports::{Expect, ObjectStore, StoreError};
use vh_domain::time::{Clock, Timestamp};
use vh_platform::s3::S3Store;

static SEQ: AtomicUsize = AtomicUsize::new(0);

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix(1_700_000_000)
    }
}

type RequestLog = Vec<(String, String, BTreeMap<String, String>)>;

struct FakeS3 {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    requests: Mutex<RequestLog>,
    addr: std::net::SocketAddr,
}

impl FakeS3 {
    fn start() -> Arc<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(Self {
            objects: Mutex::new(BTreeMap::new()),
            requests: Mutex::new(Vec::new()),
            addr,
        });
        let thread_server = Arc::clone(&server);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let server = Arc::clone(&thread_server);
                let _ = handle(stream, &server);
            }
        });
        server
    }

    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn auth_headers(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|(_, _, h)| h.get("authorization").cloned().unwrap_or_default())
            .collect()
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn reply(stream: &mut TcpStream, code: u16, text: &str, body: &[u8], head: bool) {
    let header = format!(
        "HTTP/1.1 {code} {text}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    if !head {
        let _ = stream.write_all(body);
    }
}

fn handle(mut stream: TcpStream, server: &FakeS3) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(());
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = BTreeMap::new();
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    if length > 0 {
        reader.read_exact(&mut body)?;
    }
    server
        .requests
        .lock()
        .unwrap()
        .push((method.clone(), target.clone(), headers));

    let (raw_path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target.as_str(), ""),
    };
    let path = percent_decode(raw_path);
    let rest = path.strip_prefix("/bucket").unwrap_or(&path);
    let key = rest.trim_start_matches('/').to_string();

    if method == "GET" && query.contains("list-type=2") {
        let prefix = query
            .split('&')
            .find_map(|p| p.strip_prefix("prefix="))
            .map(percent_decode)
            .unwrap_or_default();
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><IsTruncated>false</IsTruncated>",
        );
        let objects = server.objects.lock().unwrap();
        for (k, v) in objects.iter() {
            if k.starts_with(&prefix) {
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Size>{}</Size></Contents>",
                    xml_escape(k),
                    v.len()
                ));
            }
        }
        xml.push_str("</ListBucketResult>");
        reply(&mut stream, 200, "OK", xml.as_bytes(), false);
        return Ok(());
    }
    let is_head = method == "HEAD";
    match method.as_str() {
        "PUT" => {
            server.objects.lock().unwrap().insert(key, body);
            reply(&mut stream, 200, "OK", b"", false);
        }
        "GET" | "HEAD" => {
            if key == "boom" {
                reply(&mut stream, 500, "Internal Server Error", b"", is_head);
            } else if key == "denied" {
                reply(&mut stream, 403, "Forbidden", b"", is_head);
            } else if let Some(data) = server.objects.lock().unwrap().get(&key).cloned() {
                reply(&mut stream, 200, "OK", &data, is_head);
            } else {
                reply(&mut stream, 404, "Not Found", b"", is_head);
            }
        }
        "DELETE" => {
            server.objects.lock().unwrap().remove(&key);
            reply(&mut stream, 204, "No Content", b"", false);
        }
        _ => reply(&mut stream, 405, "Method Not Allowed", b"", false),
    }
    Ok(())
}

fn store(server: &FakeS3) -> S3Store {
    let pairs = vec![
        ("VH_S3_ENDPOINT".into(), format!("http://{}", server.addr)),
        ("VH_S3_ALLOW_HTTP".into(), "true".into()),
        ("VH_S3_BUCKET".into(), "bucket".into()),
        ("VH_S3_PREFIX".into(), "team".into()),
        ("VH_S3_ACCESS_KEY".into(), "AKIA".into()),
        ("VH_S3_SECRET_KEY".into(), "secret".into()),
    ];
    let layout = Layout::new("/tmp/vh-s3-data", "/tmp/vh-s3-state");
    let settings = resolve(&pairs, &[], layout).expect("config");
    S3Store::new(settings.s3().unwrap(), Arc::new(TestClock)).expect("store")
}

fn ctx() -> Ctx {
    Ctx::unbounded(Cancel::new())
}

fn sha(bytes: &[u8]) -> ContentHash {
    vh_platform::hash::sha256_bytes(bytes).unwrap()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-s3-{}-{}-{}",
        name,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn put_get_head_list_delete_round_trip_with_sigv4_headers() {
    let server = FakeS3::start();
    let s = store(&server);
    s.put_bytes("team/a", b"one", &ctx()).unwrap();
    s.put_bytes("team/b/x", b"two-two", &ctx()).unwrap();
    s.put_bytes("other/c", b"three", &ctx()).unwrap();
    assert_eq!(
        s.get_bytes("team/a", 10, &ctx()).unwrap(),
        Some(b"one".to_vec())
    );
    assert_eq!(s.get_bytes("missing", 10, &ctx()).unwrap(), None);
    let meta = s.head("team/a", &ctx()).unwrap().unwrap();
    assert_eq!(meta.size, 3);
    assert_eq!(s.head("missing", &ctx()).unwrap(), None);
    let listed: Vec<String> = s
        .list("team/", &ctx())
        .unwrap()
        .into_iter()
        .map(|o| o.key)
        .collect();
    assert_eq!(listed, vec!["team/a".to_string(), "team/b/x".to_string()]);
    let heads = server.auth_headers();
    assert!(!heads.is_empty());
    for h in heads {
        assert!(
            h.starts_with("AWS4-HMAC-SHA256 Credential=AKIA/"),
            "bad auth header: {h}"
        );
        assert!(h.contains("/auto/s3/aws4_request"), "{h}");
    }
    s.delete("team/a", &ctx()).unwrap();
    s.delete("team/a", &ctx()).unwrap();
    assert_eq!(s.get_bytes("team/a", 10, &ctx()).unwrap(), None);
    s.delete_many(&["team/b/x".into(), "other/c".into()], &ctx())
        .unwrap();
    assert!(s.list("", &ctx()).unwrap().is_empty());
}

#[test]
fn error_statuses_map_to_transient_permanent_and_missing() {
    let server = FakeS3::start();
    let s = store(&server);
    assert_eq!(
        s.get_bytes("boom", 10, &ctx()).unwrap_err(),
        StoreError::Transient("S3 status 500".into())
    );
    assert_eq!(
        s.get_bytes("denied", 10, &ctx()).unwrap_err(),
        StoreError::Permanent("S3 status 403".into())
    );
    assert_eq!(s.get_bytes("absent", 10, &ctx()).unwrap(), None);
}

#[test]
fn put_file_and_get_to_file_verify_size_hash_and_mode() {
    let server = FakeS3::start();
    let s = store(&server);
    let dir = scratch("files");
    let src = dir.join("src");
    std::fs::write(&src, b"payload").unwrap();
    let good = sha(b"payload");
    s.put_file("team/file", &src, 7, &good, &ctx()).unwrap();
    assert!(matches!(
        s.put_file("team/bad", &src, 8, &good, &ctx()),
        Err(StoreError::Local(_))
    ));
    let wrong = sha(b"other");
    assert!(matches!(
        s.put_file("team/bad2", &src, 7, &wrong, &ctx()),
        Err(StoreError::Local(_))
    ));

    let dst = dir.join("dst");
    let expect = Expect {
        size: Some(7),
        sha256: Some(good.clone()),
        max_bytes: 100,
    };
    s.get_to_file("team/file", &dst, &expect, &ctx()).unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), b"payload");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let bad_hash = Expect {
        size: Some(7),
        sha256: Some(sha(b"other")),
        max_bytes: 100,
    };
    assert!(matches!(
        s.get_to_file("team/file", &dst, &bad_hash, &ctx()),
        Err(StoreError::Invalid(_))
    ));
    let bad_size = Expect {
        size: Some(8),
        sha256: None,
        max_bytes: 100,
    };
    assert!(matches!(
        s.get_to_file("team/file", &dst, &bad_size, &ctx()),
        Err(StoreError::Invalid(_))
    ));
    let cap = Expect {
        size: None,
        sha256: None,
        max_bytes: 3,
    };
    assert!(matches!(
        s.get_to_file("team/file", &dst, &cap, &ctx()),
        Err(StoreError::Invalid(_))
    ));
    let missing = Expect {
        size: None,
        sha256: None,
        max_bytes: 10,
    };
    assert_eq!(
        s.get_to_file("team/nope", &dst, &missing, &ctx())
            .unwrap_err(),
        StoreError::Missing
    );

    // Tampered object on the server fails hash verification without touching dst.
    server
        .objects
        .lock()
        .unwrap()
        .insert("team/file".into(), b"evil!!".to_vec());
    assert!(matches!(
        s.get_to_file("team/file", &dst, &expect, &ctx()),
        Err(StoreError::Invalid(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cancelled_context_refuses_without_network() {
    let server = FakeS3::start();
    let s = store(&server);
    let cancel = Cancel::new();
    cancel.cancel();
    let ctx = Ctx::unbounded(cancel);
    let expect = Expect {
        size: None,
        sha256: None,
        max_bytes: 10,
    };
    assert_eq!(
        s.put_bytes("k", b"x", &ctx).unwrap_err(),
        StoreError::Aborted
    );
    assert_eq!(s.get_bytes("k", 10, &ctx).unwrap_err(), StoreError::Aborted);
    assert_eq!(s.head("k", &ctx).unwrap_err(), StoreError::Aborted);
    assert_eq!(s.list("", &ctx).unwrap_err(), StoreError::Aborted);
    assert_eq!(s.delete("k", &ctx).unwrap_err(), StoreError::Aborted);
    assert_eq!(
        s.get_to_file("k", std::path::Path::new("/tmp/unused"), &expect, &ctx)
            .unwrap_err(),
        StoreError::Aborted
    );
    assert_eq!(server.count(), 0);
}

fn store_with_endpoint(endpoint: &str) -> S3Store {
    let pairs = vec![
        ("VH_S3_ENDPOINT".into(), endpoint.to_string()),
        ("VH_S3_ALLOW_HTTP".into(), "true".into()),
        ("VH_S3_BUCKET".into(), "bucket".into()),
        ("VH_S3_PREFIX".into(), "team".into()),
        ("VH_S3_ACCESS_KEY".into(), "AKIA".into()),
        ("VH_S3_SECRET_KEY".into(), "secret".into()),
    ];
    let layout = Layout::new("/tmp/vh-s3-data", "/tmp/vh-s3-state");
    let settings = resolve(&pairs, &[], layout).expect("config");
    S3Store::new(settings.s3().unwrap(), Arc::new(TestClock)).expect("store")
}

fn read_one_request(stream: &mut TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    let _ = reader.read_line(&mut line);
    loop {
        let mut h = String::new();
        match reader.read_line(&mut h) {
            Ok(0) => break,
            Ok(_) if h == "\r\n" || h == "\n" => break,
            _ => {}
        }
    }
}

#[test]
fn redirects_are_not_followed() {
    let target = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let target_addr = target.local_addr().unwrap();
    let target_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&target_hits);
    std::thread::spawn(move || {
        for stream in target.incoming().flatten() {
            hits.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            read_one_request(&mut stream);
            let body = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(body.as_bytes());
        }
    });
    let s = store_with_endpoint(&format!("http://{addr}"));
    let err = s.get_bytes("team/x", 16, &ctx()).unwrap_err();
    assert!(matches!(err, StoreError::Permanent(_)), "got {err:?}");
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn stalled_response_is_bounded_by_the_context_deadline() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
            read_one_request(&mut stream);
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    });
    let s = store_with_endpoint(&format!("http://{addr}"));
    let cancel = Cancel::new();
    let deadline = Ctx::timeout(std::time::Duration::from_millis(150), cancel);
    let start = std::time::Instant::now();
    let result = s.get_bytes("team/x", 16, &deadline);
    assert!(result.is_err());
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "stalled response held the call past its deadline: {:?}",
        start.elapsed()
    );
}

#[test]
fn truncated_listing_without_token_is_rejected() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            read_one_request(&mut stream);
            let body = "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>";
            reply(&mut stream, 200, "OK", body.as_bytes(), false);
        }
    });
    let s = store_with_endpoint(&format!("http://{addr}"));
    let err = s.list("team/", &ctx()).unwrap_err();
    assert!(
        matches!(&err, StoreError::Permanent(msg) if msg.contains("truncated listing")),
        "got {err:?}"
    );
}

#[test]
fn repeated_continuation_token_is_rejected() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let server_calls = Arc::clone(&calls);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            server_calls.fetch_add(1, Ordering::SeqCst);
            read_one_request(&mut stream);
            let body = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>same</NextContinuationToken><Contents><Key>team/a</Key><Size>1</Size></Contents></ListBucketResult>";
            reply(&mut stream, 200, "OK", body.as_bytes(), false);
        }
    });
    let s = store_with_endpoint(&format!("http://{addr}"));
    let err = s.list("team/", &ctx()).unwrap_err();
    assert!(
        matches!(&err, StoreError::Permanent(msg) if msg.contains("repeated continuation token")),
        "got {err:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn keys_are_validated_consistently_with_the_memory_store() {
    let server = FakeS3::start();
    let s = store(&server);
    for key in ["", "bad\nkey", &("k".repeat(1025))] {
        assert!(
            matches!(s.get_bytes(key, 10, &ctx()), Err(StoreError::Permanent(_))),
            "key {key:?} must be rejected"
        );
        assert!(matches!(
            s.put_bytes(key, b"x", &ctx()),
            Err(StoreError::Permanent(_))
        ));
    }
}
