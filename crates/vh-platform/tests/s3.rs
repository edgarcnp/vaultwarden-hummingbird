use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};

use vh_domain::config::resolve;
use vh_domain::content::ContentHash;
use vh_domain::ctx::{Cancel, Ctx};
use vh_domain::paths::Layout;
use vh_domain::ports::{Expect, ObjectStore, StoreError};
use vh_domain::time::{Clock, Timestamp};
use vh_platform::s3::S3Store;

static SEQ: AtomicUsize = AtomicUsize::new(0);

const CA_PEM: &[u8] = include_bytes!("fixtures/tls/ca.pem");
const OTHER_CA_PEM: &[u8] = include_bytes!("fixtures/tls/other_ca.pem");
const SERVER_CERT_DER: &[u8] = include_bytes!("fixtures/tls/server_cert.der");
const SERVER_KEY_DER: &[u8] = include_bytes!("fixtures/tls/server_key.der");
const WRONG_HOST_CERT_DER: &[u8] = include_bytes!("fixtures/tls/wrong_host_cert.der");
const WRONG_HOST_KEY_DER: &[u8] = include_bytes!("fixtures/tls/wrong_host_key.der");

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix(1_700_000_000)
    }
}

type RequestLog = Vec<(String, String, BTreeMap<String, String>)>;
type UploadParts = BTreeMap<u32, (Vec<u8>, String)>;

struct FakeS3 {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    uploads: Mutex<BTreeMap<String, UploadParts>>,
    next_upload: AtomicUsize,
    fail_part_once: AtomicBool,
    fail_initiate_once: AtomicBool,
    fail_put_after_commit_once: AtomicBool,
    deny_part_always: AtomicBool,
    requests: Mutex<RequestLog>,
    auth_errors: Mutex<Vec<String>>,
    addr: SocketAddr,
}

impl FakeS3 {
    fn start() -> Arc<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(Self {
            objects: Mutex::new(BTreeMap::new()),
            uploads: Mutex::new(BTreeMap::new()),
            next_upload: AtomicUsize::new(1),
            fail_part_once: AtomicBool::new(false),
            fail_initiate_once: AtomicBool::new(false),
            fail_put_after_commit_once: AtomicBool::new(false),
            deny_part_always: AtomicBool::new(false),
            requests: Mutex::new(Vec::new()),
            auth_errors: Mutex::new(Vec::new()),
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

    fn auth_errors(&self) -> Vec<String> {
        self.auth_errors.lock().unwrap().clone()
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn test_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    let digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn verify_sigv4(
    method: &str,
    target: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<(), String> {
    let auth = headers
        .get("authorization")
        .ok_or_else(|| "missing authorization".to_string())?;
    let rest = auth
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .ok_or_else(|| "wrong authorization scheme".to_string())?;
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for part in rest.split(", ") {
        if let Some(value) = part.strip_prefix("Credential=") {
            credential = Some(value);
        } else if let Some(value) = part.strip_prefix("SignedHeaders=") {
            signed_headers = Some(value);
        } else if let Some(value) = part.strip_prefix("Signature=") {
            signature = Some(value);
        }
    }
    let credential = credential.ok_or_else(|| "missing credential".to_string())?;
    let credential_parts: Vec<&str> = credential.split('/').collect();
    if credential_parts.len() != 5
        || credential_parts[0] != "AKIA"
        || credential_parts[2] != "auto"
        || credential_parts[3] != "s3"
        || credential_parts[4] != "aws4_request"
    {
        return Err(format!("invalid credential scope: {credential}"));
    }
    let date = credential_parts[1];
    if date.len() != 8 || !date.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid credential date: {date}"));
    }
    let signed_headers = signed_headers.ok_or_else(|| "missing signed headers".to_string())?;
    if signed_headers != "host;x-amz-content-sha256;x-amz-date" {
        return Err(format!("unexpected signed headers: {signed_headers}"));
    }
    let amz_date = headers
        .get("x-amz-date")
        .ok_or_else(|| "missing x-amz-date".to_string())?;
    if amz_date.len() != 16 || &amz_date[..8] != date || !amz_date.ends_with('Z') {
        return Err(format!("invalid x-amz-date: {amz_date}"));
    }
    let host = headers
        .get("host")
        .ok_or_else(|| "missing host".to_string())?;
    let payload_hash = headers
        .get("x-amz-content-sha256")
        .ok_or_else(|| "missing content hash".to_string())?;
    let actual_payload_hash = hex_lower(&Sha256::digest(body));
    if payload_hash != &actual_payload_hash {
        return Err(format!(
            "payload hash mismatch: header {payload_hash}, actual {actual_payload_hash}"
        ));
    }
    let (uri, query) = match target.split_once('?') {
        Some((uri, query)) => (uri, query),
        None => (target, ""),
    };
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let canonical_request =
        format!("{method}\n{uri}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date}/auto/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex_lower(&Sha256::digest(canonical_request.as_bytes()))
    );
    let mut key_material = Vec::from(b"AWS4".as_slice());
    key_material.extend_from_slice(b"secret");
    let k_date = test_hmac_sha256(&key_material, date.as_bytes());
    let k_region = test_hmac_sha256(&k_date, b"auto");
    let k_service = test_hmac_sha256(&k_region, b"s3");
    let k_signing = test_hmac_sha256(&k_service, b"aws4_request");
    let expected = hex_lower(&test_hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    match signature {
        Some(got) if got == expected => Ok(()),
        Some(got) => Err(format!(
            "signature mismatch: got {got}, expected {expected}"
        )),
        None => Err("missing signature".to_string()),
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

fn query_value(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (percent_decode(key) == name).then(|| percent_decode(value))
    })
}

fn xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let rest = &block[start..];
    let end = rest.find(&close)?;
    Some(
        rest[..end]
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'"),
    )
}

fn completed_parts(body: &str) -> Option<Vec<(u32, String)>> {
    let mut parts = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find("<Part>") {
        let after = &rest[start + "<Part>".len()..];
        let end = after.find("</Part>")?;
        let block = &after[..end];
        let number = xml_tag(block, "PartNumber")?.parse::<u32>().ok()?;
        let etag = xml_tag(block, "ETag")?;
        if etag.is_empty() {
            return None;
        }
        parts.push((number, etag));
        rest = &after[end + "</Part>".len()..];
    }
    Some(parts)
}

fn etag(bytes: &[u8]) -> String {
    format!(
        "\"{}\"",
        vh_platform::hash::sha256_bytes(bytes).unwrap().as_str()
    )
}

fn reply_headers(
    stream: &mut TcpStream,
    code: u16,
    text: &str,
    body: &[u8],
    head: bool,
    extra: &[(&str, &str)],
) {
    let mut header = format!(
        "HTTP/1.1 {code} {text}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        header.push_str(&format!("{name}: {value}\r\n"));
    }
    header.push_str("\r\n");
    let _ = stream.write_all(header.as_bytes());
    if !head {
        let _ = stream.write_all(body);
    }
}

fn reply(stream: &mut TcpStream, code: u16, text: &str, body: &[u8], head: bool) {
    reply_headers(stream, code, text, body, head, &[]);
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
        .push((method.clone(), target.clone(), headers.clone()));

    if let Err(err) = verify_sigv4(&method, &target, &headers, &body) {
        server
            .auth_errors
            .lock()
            .unwrap()
            .push(format!("{method} {target}: {err}"));
        reply(&mut stream, 403, "Forbidden", b"", false);
        return Ok(());
    }

    let (raw_path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target.as_str(), ""),
    };
    let path = percent_decode(raw_path);
    let rest = path.strip_prefix("/bucket").unwrap_or(&path);
    let key = rest.trim_start_matches('/').to_string();

    if method == "POST" {
        if query_value(query, "uploads").is_some() {
            if server.fail_initiate_once.swap(false, Ordering::SeqCst) {
                reply(&mut stream, 500, "Internal Server Error", b"", false);
                return Ok(());
            }
            let n = server.next_upload.fetch_add(1, Ordering::SeqCst);
            let upload_id = format!("upload-{n}");
            server
                .uploads
                .lock()
                .unwrap()
                .insert(upload_id.clone(), BTreeMap::new());
            let body = format!(
                "<InitiateMultipartUploadResult><Bucket>bucket</Bucket><Key>{key}</Key><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"
            );
            reply(&mut stream, 200, "OK", body.as_bytes(), false);
            return Ok(());
        }
        if let Some(upload_id) = query_value(query, "uploadId") {
            let upload = server.uploads.lock().unwrap().remove(&upload_id);
            let Some(parts) = upload else {
                reply(&mut stream, 404, "NoSuchUpload", b"", false);
                return Ok(());
            };
            let Some(requested) = completed_parts(std::str::from_utf8(&body).unwrap_or("")) else {
                reply(&mut stream, 400, "InvalidRequest", b"", false);
                return Ok(());
            };
            let mut assembled = Vec::new();
            for (number, etag) in requested {
                let Some((part, stored_etag)) = parts.get(&number) else {
                    reply(&mut stream, 400, "InvalidPart", b"", false);
                    return Ok(());
                };
                if stored_etag != &etag {
                    reply(&mut stream, 400, "InvalidPart", b"", false);
                    return Ok(());
                }
                assembled.extend_from_slice(part);
            }
            server
                .objects
                .lock()
                .unwrap()
                .insert(key.clone(), assembled);
            let response = format!(
                "<CompleteMultipartUploadResult><Bucket>bucket</Bucket><Key>{key}</Key><ETag>\"done\"</ETag></CompleteMultipartUploadResult>"
            );
            reply(&mut stream, 200, "OK", response.as_bytes(), false);
            return Ok(());
        }
        reply(&mut stream, 405, "Method Not Allowed", b"", false);
        return Ok(());
    }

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
            if let Some(upload_id) = query_value(query, "uploadId") {
                let number = query_value(query, "partNumber").and_then(|v| v.parse::<u32>().ok());
                let Some(number) = number else {
                    reply(&mut stream, 400, "InvalidRequest", b"", false);
                    return Ok(());
                };
                if number == 2 && server.deny_part_always.load(Ordering::SeqCst) {
                    reply(&mut stream, 403, "Forbidden", b"", false);
                    return Ok(());
                }
                if number == 2 && server.fail_part_once.swap(false, Ordering::SeqCst) {
                    reply(&mut stream, 500, "Internal Server Error", b"", false);
                    return Ok(());
                }
                let mut uploads = server.uploads.lock().unwrap();
                let Some(parts) = uploads.get_mut(&upload_id) else {
                    reply(&mut stream, 404, "NoSuchUpload", b"", false);
                    return Ok(());
                };
                let part_etag = etag(&body);
                parts.insert(number, (body, part_etag.clone()));
                drop(uploads);
                reply_headers(&mut stream, 200, "OK", b"", false, &[("ETag", &part_etag)]);
                return Ok(());
            }
            let existing = server.objects.lock().unwrap().get(&key).cloned();
            let current = existing.as_ref().map(|bytes| etag(bytes));
            let mismatch = headers
                .get("if-match")
                .is_some_and(|wanted| Some(wanted) != current.as_ref());
            let create_only = headers.get("if-none-match").is_some_and(|v| v == "*");
            if mismatch || (create_only && existing.is_some()) {
                reply(&mut stream, 412, "Precondition Failed", b"", false);
            } else {
                let new_etag = etag(&body);
                server.objects.lock().unwrap().insert(key, body);
                if server
                    .fail_put_after_commit_once
                    .swap(false, Ordering::SeqCst)
                {
                    reply(&mut stream, 500, "Internal Server Error", b"", false);
                } else {
                    reply_headers(&mut stream, 200, "OK", b"", false, &[("ETag", &new_etag)]);
                }
            }
        }
        "GET" | "HEAD" => {
            if key == "boom" {
                reply(&mut stream, 500, "Internal Server Error", b"", is_head);
            } else if key == "denied" {
                reply(&mut stream, 403, "Forbidden", b"", is_head);
            } else if let Some(data) = server.objects.lock().unwrap().get(&key).cloned() {
                let tag = etag(&data);
                reply_headers(&mut stream, 200, "OK", &data, is_head, &[("ETag", &tag)]);
            } else {
                reply(&mut stream, 404, "Not Found", b"", is_head);
            }
        }
        "DELETE" => {
            if let Some(upload_id) = query_value(query, "uploadId") {
                server.uploads.lock().unwrap().remove(&upload_id);
                reply(&mut stream, 204, "No Content", b"", false);
                return Ok(());
            }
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
    assert_eq!(server.auth_errors(), Vec::<String>::new());
}

#[test]
fn sigv4_verifier_rejects_tampered_signature_and_body() {
    let server = FakeS3::start();
    let s = store(&server);
    assert!(s.list("", &ctx()).unwrap().is_empty());
    let (method, target, headers) = server.requests.lock().unwrap()[0].clone();
    assert!(verify_sigv4(&method, &target, &headers, b"").is_ok());
    let mut tampered = headers.clone();
    let auth = tampered.get_mut("authorization").unwrap();
    let last = auth.pop().unwrap();
    auth.push(if last == '0' { '1' } else { '0' });
    assert!(verify_sigv4(&method, &target, &tampered, b"").is_err());
    assert!(verify_sigv4(&method, &target, &headers, b"x").is_err());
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

#[test]
fn conditional_put_uses_etag_preconditions_and_reports_conflict() {
    let server = FakeS3::start();
    let s = store(&server);
    s.put_bytes_versioned("team/meta", b"one", None, &ctx())
        .unwrap();
    assert_eq!(
        s.put_bytes_versioned("team/meta", b"two", None, &ctx())
            .unwrap_err(),
        StoreError::Conflict
    );
    let first = s
        .get_bytes_versioned("team/meta", 100, &ctx())
        .unwrap()
        .expect("object");
    assert_eq!(first.bytes, b"one");
    assert!(!first.version.is_empty());
    assert_eq!(
        s.get_bytes_versioned("team/missing", 100, &ctx()).unwrap(),
        None
    );
    assert_eq!(
        s.put_bytes_versioned("team/meta", b"bad", Some("\"stale\""), &ctx())
            .unwrap_err(),
        StoreError::Conflict
    );
    s.put_bytes_versioned("team/meta", b"two", Some(&first.version), &ctx())
        .unwrap();
    let second = s
        .get_bytes_versioned("team/meta", 100, &ctx())
        .unwrap()
        .expect("object");
    assert_eq!(second.bytes, b"two");
    assert_ne!(first.version, second.version);
    assert_eq!(
        s.put_bytes_versioned("team/meta", b"stale", Some(&first.version), &ctx())
            .unwrap_err(),
        StoreError::Conflict
    );
    assert_eq!(
        s.put_bytes_versioned("team/absent", b"x", Some(&second.version), &ctx())
            .unwrap_err(),
        StoreError::Conflict
    );

    let requests = server.requests.lock().unwrap();
    let puts: Vec<(Option<String>, Option<String>)> = requests
        .iter()
        .filter(|(method, _, _)| method == "PUT")
        .map(|(_, _, headers)| {
            (
                headers.get("if-none-match").cloned(),
                headers.get("if-match").cloned(),
            )
        })
        .collect();
    assert_eq!(
        puts,
        vec![
            (Some("*".to_string()), None),
            (Some("*".to_string()), None),
            (None, Some("\"stale\"".to_string())),
            (None, Some(first.version.clone())),
            (None, Some(first.version.clone())),
            (None, Some(second.version.clone())),
        ]
    );
}

#[test]
fn conditional_create_reconciles_commit_then_transient_failure() {
    let server = FakeS3::start();
    let s = store(&server);
    server
        .fail_put_after_commit_once
        .store(true, Ordering::SeqCst);
    s.put_bytes_versioned("team/meta", b"created", None, &ctx())
        .unwrap();
    assert_eq!(
        server
            .objects
            .lock()
            .unwrap()
            .get("team/meta")
            .map(Vec::as_slice),
        Some(b"created".as_slice())
    );
    let puts = server
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(method, _, _)| method == "PUT")
        .count();
    assert_eq!(puts, 2, "ambiguous create should be retried once");
}

#[test]
fn conditional_replace_reconciles_commit_then_transient_failure() {
    let server = FakeS3::start();
    let s = store(&server);
    s.put_bytes("team/meta", b"old", &ctx()).unwrap();
    let first = s
        .get_bytes_versioned("team/meta", 100, &ctx())
        .unwrap()
        .expect("seeded object");
    server
        .fail_put_after_commit_once
        .store(true, Ordering::SeqCst);
    s.put_bytes_versioned("team/meta", b"new", Some(&first.version), &ctx())
        .unwrap();
    assert_eq!(
        server
            .objects
            .lock()
            .unwrap()
            .get("team/meta")
            .map(Vec::as_slice),
        Some(b"new".as_slice())
    );
    let puts = server
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(method, _, _)| method == "PUT")
        .count();
    assert_eq!(
        puts, 3,
        "seeded put plus initial and retried conditional replace"
    );
}

#[test]
fn versioned_get_rejects_missing_etag_header() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            read_one_request(&mut stream);
            reply(&mut stream, 200, "OK", b"payload", false);
        }
    });
    let s = store_with_endpoint(&format!("http://{addr}"));
    let err = s.get_bytes_versioned("team/meta", 100, &ctx()).unwrap_err();
    assert!(
        matches!(&err, StoreError::Permanent(msg) if msg.contains("etag")),
        "got {err:?}"
    );
}

fn tls_config(cert_der: &'static [u8], key_der: &'static [u8]) -> Arc<ServerConfig> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec())),
        )
        .unwrap();
    Arc::new(config)
}

fn serve_tls(
    listener: TcpListener,
    config: Arc<ServerConfig>,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            let Ok((tcp, _)) = listener.accept() else {
                return;
            };
            if stop_flag.load(Ordering::Relaxed) {
                return;
            }
            let Ok(connection) = ServerConnection::new(Arc::clone(&config)) else {
                continue;
            };
            let mut tls = StreamOwned::new(connection, tcp);
            let mut request = Vec::new();
            let mut buf = [0u8; 2048];
            let mut request_complete = false;
            loop {
                match tls.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        request.extend_from_slice(&buf[..n]);
                        if request.windows(4).any(|window| window == b"\r\n\r\n") {
                            request_complete = true;
                            break;
                        }
                        if request.len() > 64 * 1024 {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if !request_complete {
                continue;
            }
            let body = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(head.as_bytes());
            let _ = tls.write_all(body);
            let _ = tls.flush();
        }
    });
    (stop, handle)
}

fn stop_tls(addr: SocketAddr, stop: Arc<AtomicBool>, handle: std::thread::JoinHandle<()>) {
    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(addr);
    handle.join().expect("tls server thread");
}

fn tls_store(root: &Path, addr: SocketAddr, ca_pem: &[u8]) -> S3Store {
    let layout = Layout::new(root.join("data"), root.join("state"));
    std::fs::create_dir_all(layout.control_dir()).unwrap();
    let ca = layout.control_dir().join("ca.pem");
    std::fs::write(&ca, ca_pem).unwrap();
    let pairs = vec![
        ("VH_S3_ENDPOINT".into(), format!("https://{addr}")),
        ("VH_S3_BUCKET".into(), "bucket".into()),
        ("VH_S3_PREFIX".into(), "team".into()),
        ("VH_S3_ACCESS_KEY".into(), "AKIA".into()),
        ("VH_S3_SECRET_KEY".into(), "secret".into()),
        ("VH_S3_CA_FILE".into(), ca.to_string_lossy().into_owned()),
    ];
    let settings = resolve(&pairs, &[], layout).expect("config");
    S3Store::new(settings.s3().unwrap(), Arc::new(TestClock)).expect("store")
}

#[test]
fn https_with_custom_ca_completes_a_request() {
    let root = scratch("https-ok");
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let s = tls_store(&root, addr, CA_PEM);
    let (stop, server) = serve_tls(listener, tls_config(SERVER_CERT_DER, SERVER_KEY_DER));
    let listed = s.list("", &ctx()).unwrap();
    assert!(listed.is_empty());
    stop_tls(addr, stop, server);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn https_rejects_a_certificate_from_an_unknown_ca() {
    let root = scratch("https-other-ca");
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let s = tls_store(&root, addr, OTHER_CA_PEM);
    let (stop, server) = serve_tls(listener, tls_config(SERVER_CERT_DER, SERVER_KEY_DER));
    let err = s.list("", &ctx()).unwrap_err();
    stop_tls(addr, stop, server);
    match err {
        StoreError::Local(ref why) => {
            assert!(
                why.contains("UnknownIssuer"),
                "expected unknown-issuer error, got {why}"
            );
        }
        other => panic!("expected TLS trust failure, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn https_rejects_a_certificate_for_the_wrong_host() {
    let root = scratch("https-wrong-host");
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let s = tls_store(&root, addr, CA_PEM);
    let (stop, server) = serve_tls(
        listener,
        tls_config(WRONG_HOST_CERT_DER, WRONG_HOST_KEY_DER),
    );
    let err = s.list("", &ctx()).unwrap_err();
    stop_tls(addr, stop, server);
    match err {
        StoreError::Local(ref why) => {
            assert!(
                why.contains("wrong.example"),
                "expected hostname verification error, got {why}"
            );
        }
        other => panic!("expected hostname verification failure, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&root);
}

fn write_large_file(path: &std::path::Path, size: usize) -> ContentHash {
    use std::io::Write;
    let data = vec![b'x'; size];
    let mut file = std::fs::File::create(path).unwrap();
    file.write_all(&data).unwrap();
    file.flush().unwrap();
    vh_platform::hash::sha256_bytes(&data).unwrap()
}

#[test]
fn large_put_file_uses_multipart_upload_and_completes() {
    let server = FakeS3::start();
    let s = store(&server);
    let dir = scratch("multipart");
    let src = dir.join("large");
    let size = 8 * 1024 * 1024 + 1024;
    let good = write_large_file(&src, size);
    s.put_file("team/large", &src, size as u64, &good, &ctx())
        .unwrap();
    let stored = server.objects.lock().unwrap().get("team/large").cloned();
    let stored = stored.expect("completed object");
    assert_eq!(stored.len(), size);
    assert_eq!(vh_platform::hash::sha256_bytes(&stored).unwrap(), good);
    assert!(server.uploads.lock().unwrap().is_empty());

    let requests = server.requests.lock().unwrap();
    let methods: Vec<&str> = requests.iter().map(|(m, _, _)| m.as_str()).collect();
    assert_eq!(methods, vec!["POST", "PUT", "PUT", "POST"]);
    assert!(requests[0].1.contains("uploads="), "{}", requests[0].1);
    assert!(
        requests[1].1.contains("partNumber=1") && requests[1].1.contains("uploadId=upload-1"),
        "{}",
        requests[1].1
    );
    assert!(
        requests[2].1.contains("partNumber=2") && requests[2].1.contains("uploadId=upload-1"),
        "{}",
        requests[2].1
    );
    assert!(
        requests[3].1.contains("uploadId=upload-1"),
        "{}",
        requests[3].1
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multipart_upload_retries_only_the_failed_part() {
    let server = FakeS3::start();
    let s = store(&server);
    server.fail_part_once.store(true, Ordering::SeqCst);
    let dir = scratch("multipart-retry");
    let src = dir.join("large");
    let size = 8 * 1024 * 1024 + 1024;
    let good = write_large_file(&src, size);
    s.put_file("team/large", &src, size as u64, &good, &ctx())
        .unwrap();
    assert_eq!(
        vh_platform::hash::sha256_bytes(server.objects.lock().unwrap().get("team/large").unwrap())
            .unwrap(),
        good
    );
    let requests = server.requests.lock().unwrap();
    let count = |method: &str, needle: &str| {
        requests
            .iter()
            .filter(|(m, target, _)| m == method && target.contains(needle))
            .count()
    };
    assert_eq!(count("POST", "uploads="), 1);
    assert_eq!(count("PUT", "partNumber=1"), 1);
    assert_eq!(count("PUT", "partNumber=2"), 2);
    assert_eq!(count("POST", "uploadId=upload-1"), 1);
    assert_eq!(count("DELETE", "uploadId="), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multipart_initiate_is_not_retried_on_transient_failure() {
    let server = FakeS3::start();
    let s = store(&server);
    server.fail_initiate_once.store(true, Ordering::SeqCst);
    let dir = scratch("multipart-initiate");
    let src = dir.join("large");
    let size = 8 * 1024 * 1024 + 1024;
    let good = write_large_file(&src, size);
    let err = s
        .put_file("team/large", &src, size as u64, &good, &ctx())
        .unwrap_err();
    assert!(matches!(err, StoreError::Transient(_)), "got {err:?}");
    let requests = server.requests.lock().unwrap();
    let posts = requests
        .iter()
        .filter(|(method, target, _)| method == "POST" && target.contains("uploads="))
        .count();
    assert_eq!(posts, 1, "multipart initiation must not blindly retry");
    assert!(server.uploads.lock().unwrap().is_empty());
    assert!(!server.objects.lock().unwrap().contains_key("team/large"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multipart_upload_aborts_on_part_failure() {
    let server = FakeS3::start();
    let s = store(&server);
    server.deny_part_always.store(true, Ordering::SeqCst);
    let dir = scratch("multipart-abort");
    let src = dir.join("large");
    let size = 8 * 1024 * 1024 + 1024;
    let good = write_large_file(&src, size);
    assert_eq!(
        s.put_file("team/large", &src, size as u64, &good, &ctx())
            .unwrap_err(),
        StoreError::Permanent("S3 status 403".into())
    );
    assert!(server.uploads.lock().unwrap().is_empty());
    assert!(!server.objects.lock().unwrap().contains_key("team/large"));
    let requests = server.requests.lock().unwrap();
    let last = requests.last().expect("requests");
    assert_eq!(last.0, "DELETE");
    assert!(last.1.contains("uploadId=upload-1"), "{}", last.1);
    let _ = std::fs::remove_dir_all(&dir);
}
