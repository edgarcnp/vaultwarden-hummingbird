use std::collections::BTreeMap;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use vh_app::supervise::{Programs, Supervisor, SupervisorDeps, Timeouts};
use vh_domain::config::{Settings, resolve};
use vh_domain::content::ContentHash;
use vh_domain::ctx::Ctx;
use vh_domain::paths::Layout;
use vh_domain::ports::{Expect, ListedObject, ObjectMeta, ObjectStore, StoreError};
use vh_domain::process::{ChildProcess, ExitStatus, ProcessHost, ProcessSpec, Signal, WaitOutcome};
use vh_domain::time::{Clock, Timestamp};
use vh_platform::memory_store::MemoryObjectStore;

static SEQ: AtomicUsize = AtomicUsize::new(0);

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix(1_700_000_000)
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vh-sup-{}-{}-{}",
        name,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct FakeState {
    status: Mutex<Option<ExitStatus>>,
    cv: Condvar,
    signals: Mutex<Vec<Signal>>,
}

impl FakeState {
    fn running() -> Arc<Self> {
        Arc::new(Self {
            status: Mutex::new(None),
            cv: Condvar::new(),
            signals: Mutex::new(Vec::new()),
        })
    }
    fn exited(code: i32) -> Arc<Self> {
        Arc::new(Self {
            status: Mutex::new(Some(ExitStatus {
                code: Some(code),
                signal: None,
            })),
            cv: Condvar::new(),
            signals: Mutex::new(Vec::new()),
        })
    }
    fn force_exit(&self, code: i32) {
        let mut status = self.status.lock().unwrap();
        if status.is_none() {
            *status = Some(ExitStatus {
                code: Some(code),
                signal: None,
            });
            self.cv.notify_all();
        }
    }
}

struct FakeChild {
    pid: u32,
    state: Arc<FakeState>,
}

impl ChildProcess for FakeChild {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn wait(&self, timeout: Duration) -> WaitOutcome {
        let mut status = self.state.status.lock().unwrap();
        if let Some(s) = *status {
            return WaitOutcome::Exited(s);
        }
        let (guard, _) = self.state.cv.wait_timeout(status, timeout).unwrap();
        status = guard;
        match *status {
            Some(s) => WaitOutcome::Exited(s),
            None => WaitOutcome::TimedOut,
        }
    }

    fn signal(&self, signal: Signal) -> Result<(), String> {
        let mut signals = self.state.signals.lock().unwrap();
        if signals.contains(&signal) && matches!(signal, Signal::Kill) {
            // idempotent
        }
        signals.push(signal);
        drop(signals);
        let mut status = self.state.status.lock().unwrap();
        if status.is_none() {
            *status = Some(ExitStatus {
                code: None,
                signal: Some(match signal {
                    Signal::Term => 15,
                    Signal::Kill => 9,
                    Signal::Hup => 1,
                    Signal::Int => 2,
                    Signal::Quit => 3,
                }),
            });
            self.state.cv.notify_all();
        }
        Ok(())
    }
}

struct FakeHost {
    specs: Mutex<Vec<ProcessSpec>>,
    tailscaled: Mutex<Option<Arc<FakeState>>>,
    vault: Mutex<Option<Arc<FakeState>>>,
    sockets: Mutex<Vec<UnixListener>>,
    vault_spawned: (Mutex<bool>, Condvar),
    serve_status_ok: AtomicBool,
    tailscaled_exit_early: AtomicBool,
    vault_spawn_flag: Mutex<Option<Arc<AtomicBool>>>,
    next_pid: AtomicUsize,
}

impl FakeHost {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            specs: Mutex::new(Vec::new()),
            tailscaled: Mutex::new(None),
            vault: Mutex::new(None),
            sockets: Mutex::new(Vec::new()),
            vault_spawned: (Mutex::new(false), Condvar::new()),
            serve_status_ok: AtomicBool::new(true),
            tailscaled_exit_early: AtomicBool::new(false),
            vault_spawn_flag: Mutex::new(None),
            next_pid: AtomicUsize::new(1000),
        })
    }

    fn set_vault_spawn_flag(&self, flag: Arc<AtomicBool>) {
        *self.vault_spawn_flag.lock().unwrap() = Some(flag);
    }

    fn specs(&self) -> Vec<ProcessSpec> {
        self.specs.lock().unwrap().clone()
    }

    fn specs_for(&self, program: &str) -> Vec<ProcessSpec> {
        self.specs()
            .into_iter()
            .filter(|s| s.program == program)
            .collect()
    }

    fn wait_vault_spawned(&self, timeout: Duration) {
        let (lock, cv) = &self.vault_spawned;
        let mut spawned = lock.lock().unwrap();
        if *spawned {
            return;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                panic!("vault was not spawned");
            }
            let (guard, _) = cv.wait_timeout(spawned, left).unwrap();
            spawned = guard;
            if *spawned {
                return;
            }
        }
    }

    fn force_tailscaled_exit(&self, code: i32) {
        if let Some(state) = self.tailscaled.lock().unwrap().as_ref() {
            state.force_exit(code);
        } else {
            panic!("tailscaled not spawned");
        }
    }

    fn signals_for(&self, which: &str) -> Vec<Signal> {
        let state = match which {
            "tailscaled" => self.tailscaled.lock().unwrap().clone(),
            "vault" => self.vault.lock().unwrap().clone(),
            _ => panic!("unknown child {which}"),
        };
        state
            .map(|s| s.signals.lock().unwrap().clone())
            .unwrap_or_default()
    }

    fn handle(&self, spec: &ProcessSpec) -> Box<dyn ChildProcess> {
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed) as u32;
        let _ = spec;
        let state = match spec.program.as_str() {
            "tailscaled" => {
                if self.tailscaled_exit_early.load(Ordering::SeqCst) {
                    let state = FakeState::exited(1);
                    *self.tailscaled.lock().unwrap() = Some(Arc::clone(&state));
                    return Box::new(FakeChild { pid, state });
                }
                if let Some(pos) = spec.args.iter().position(|a| a == "--socket")
                    && let Some(socket) = spec.args.get(pos + 1)
                {
                    let _ = std::fs::remove_file(socket);
                    match UnixListener::bind(socket) {
                        Ok(listener) => {
                            self.sockets.lock().unwrap().push(listener);
                        }
                        Err(e) => panic!("fake tailscaled socket bind failed: {e}"),
                    }
                }
                let state = FakeState::running();
                *self.tailscaled.lock().unwrap() = Some(Arc::clone(&state));
                state
            }
            "vaultwarden" => {
                let state = FakeState::running();
                *self.vault.lock().unwrap() = Some(Arc::clone(&state));
                if let Some(flag) = self.vault_spawn_flag.lock().unwrap().as_ref() {
                    flag.store(true, Ordering::SeqCst);
                }
                let (lock, cv) = &self.vault_spawned;
                *lock.lock().unwrap() = true;
                cv.notify_all();
                state
            }
            "tailscale" => {
                let is_serve_status = spec.args.iter().any(|a| a == "status")
                    && spec.args.iter().any(|a| a == "serve");
                if is_serve_status && let Some(out) = &spec.stdout_path {
                    let body = if self.serve_status_ok.load(Ordering::SeqCst) {
                        let target = self
                            .specs
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|s| s.program == "tailscale")
                            .flat_map(|s| s.args.iter())
                            .find(|a| a.starts_with("http://127.0.0.1:"))
                            .cloned()
                            .unwrap_or_else(|| "http://127.0.0.1:0".to_string());
                        format!(
                            "{{\"Web\":{{\"https://node.tailnet.ts.net:443\":{{\"Handlers\":[{{\"Proxy\":\"{target}\"}}]}}}}}}"
                        )
                    } else {
                        "{\"Web\":{}}".to_string()
                    };
                    let _ = std::fs::write(out, body);
                }
                FakeState::exited(0)
            }
            other => panic!("unexpected program {other}"),
        };
        Box::new(FakeChild { pid, state })
    }
}

impl ProcessHost for FakeHost {
    fn spawn(&self, spec: &ProcessSpec) -> Result<Box<dyn ChildProcess>, String> {
        self.specs.lock().unwrap().push(spec.clone());
        Ok(self.handle(spec))
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.local_addr().unwrap().port()
}

fn base_pairs(gate: u16, vault: u16, serve: bool) -> Vec<(String, String)> {
    vec![
        ("VH_TAILSCALE_AUTHKEY".to_string(), "tskey-test".to_string()),
        ("VH_GATE_PORT".to_string(), gate.to_string()),
        ("VH_VAULT_PORT".to_string(), vault.to_string()),
        ("VH_TAILSCALE_SERVE".to_string(), serve.to_string()),
    ]
}

fn settings(layout: &Layout, pairs: Vec<(String, String)>) -> Settings {
    resolve(&pairs, &[], layout.clone()).expect("config")
}

fn programs() -> Programs {
    Programs {
        tailscaled: "tailscaled".into(),
        tailscale: "tailscale".into(),
        vaultwarden: "vaultwarden".into(),
    }
}

fn timeouts() -> Timeouts {
    Timeouts {
        daemon_wait: Duration::from_secs(2),
        auth: Duration::from_secs(2),
        serve: Duration::from_secs(2),
        serve_retry_delay: Duration::from_millis(10),
        term_grace: Duration::from_millis(300),
        kill_grace: Duration::from_millis(300),
        persist: Duration::from_secs(3),
        forced_persist: Duration::from_millis(500),
    }
}

fn deps(host: Arc<FakeHost>, store: Option<Arc<dyn ObjectStore>>) -> SupervisorDeps {
    SupervisorDeps {
        host,
        store,
        clock: Arc::new(TestClock),
        programs: programs(),
        timeouts: timeouts(),
    }
}

struct BlockingStore {
    inner: MemoryObjectStore,
    armed: Arc<AtomicBool>,
    entered: (Mutex<bool>, Condvar),
    release: (Mutex<bool>, Condvar),
}

impl BlockingStore {
    fn new(armed: Arc<AtomicBool>) -> Self {
        Self {
            inner: MemoryObjectStore::default(),
            armed,
            entered: (Mutex::new(false), Condvar::new()),
            release: (Mutex::new(false), Condvar::new()),
        }
    }

    fn wait_entered(&self, timeout: Duration) {
        let (lock, cv) = &self.entered;
        let mut entered = lock.lock().unwrap();
        let deadline = Instant::now() + timeout;
        while !*entered {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "reactor never reached the blocking store");
            let (guard, _) = cv.wait_timeout(entered, left).unwrap();
            entered = guard;
        }
    }

    fn release(&self) {
        let (lock, cv) = &self.release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }

    fn wait_for_release(&self) {
        let (lock, cv) = &self.release;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cv.wait(released).unwrap();
        }
    }
}

impl ObjectStore for BlockingStore {
    fn put_bytes(&self, key: &str, bytes: &[u8], ctx: &Ctx) -> Result<(), StoreError> {
        self.inner.put_bytes(key, bytes, ctx)
    }

    fn put_file(
        &self,
        key: &str,
        path: &Path,
        size: u64,
        sha256: &ContentHash,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        self.inner.put_file(key, path, size, sha256, ctx)
    }

    fn get_bytes(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get_bytes(key, max_bytes, ctx)
    }

    fn get_bytes_versioned(
        &self,
        key: &str,
        max_bytes: usize,
        ctx: &Ctx,
    ) -> Result<Option<vh_domain::ports::VersionedBytes>, StoreError> {
        if self.armed.load(Ordering::SeqCst) {
            let (lock, cv) = &self.entered;
            *lock.lock().unwrap() = true;
            cv.notify_all();
            self.wait_for_release();
        }
        self.inner.get_bytes_versioned(key, max_bytes, ctx)
    }

    fn put_bytes_versioned(
        &self,
        key: &str,
        bytes: &[u8],
        expected: Option<&str>,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        self.inner.put_bytes_versioned(key, bytes, expected, ctx)
    }

    fn get_to_file(
        &self,
        key: &str,
        dst: &Path,
        expect: &Expect,
        ctx: &Ctx,
    ) -> Result<(), StoreError> {
        self.inner.get_to_file(key, dst, expect, ctx)
    }

    fn head(&self, key: &str, ctx: &Ctx) -> Result<Option<ObjectMeta>, StoreError> {
        self.inner.head(key, ctx)
    }

    fn list(&self, prefix: &str, ctx: &Ctx) -> Result<Vec<ListedObject>, StoreError> {
        self.inner.list(prefix, ctx)
    }

    fn delete(&self, key: &str, ctx: &Ctx) -> Result<(), StoreError> {
        self.inner.delete(key, ctx)
    }

    fn delete_many(&self, keys: &[String], ctx: &Ctx) -> Result<(), StoreError> {
        self.inner.delete_many(keys, ctx)
    }
}

#[test]
fn boots_services_and_stops_gracefully() {
    let root = scratch("boot");
    let l = Layout::new(root.join("data"), root.join("state"));
    let gate = free_port();
    let vault = free_port();
    let mut pairs = base_pairs(gate, vault, false);
    pairs.push(("VAULTWARDEN_DOMAIN".into(), "vault.example".into()));
    let cfg = settings(&l, pairs);
    let host = FakeHost::new();
    let sup = Supervisor::new(cfg, deps(Arc::clone(&host), None)).expect("supervisor");
    let stop = sup.stop_handle();
    let runner = std::thread::spawn(move || sup.run());
    host.wait_vault_spawned(Duration::from_secs(5));

    let tsd = &host.specs_for("tailscaled")[0];
    assert!(tsd.args.iter().any(|a| a == "--tun=userspace-networking"));
    assert!(tsd.args.iter().any(|a| a == "--socket"));
    assert!(tsd.args.iter().any(|a| a.ends_with("tailscaled.state")));
    assert!(!tsd.fs_allow.is_empty(), "tailscaled needs an allowlist");

    let cli = host.specs_for("tailscale");
    let up = cli
        .iter()
        .find(|s| s.args.iter().any(|a| a == "up"))
        .expect("tailscale up");
    assert!(up.args.iter().any(|a| a.starts_with("--auth-key=file:")));
    assert!(up.args.iter().any(|a| a == "--accept-dns=false"));
    assert!(!cli.iter().any(|s| s.args.iter().any(|a| a == "serve")));

    let vault_spec = &host.specs_for("vaultwarden")[0];
    let env: BTreeMap<String, String> = vault_spec
        .env
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert_eq!(
        env.get("ROCKET_PORT").map(String::as_str),
        Some(vault.to_string().as_str())
    );
    assert_eq!(
        env.get("ROCKET_ADDRESS").map(String::as_str),
        Some("127.0.0.1")
    );
    assert_eq!(
        env.get("DATA_FOLDER").map(String::as_str),
        Some(l.data_root().to_str().unwrap())
    );
    assert_eq!(env.get("SIGNUPS_ALLOWED").map(String::as_str), Some("true"));
    assert_eq!(env.get("DOMAIN").map(String::as_str), Some("vault.example"));
    assert!(!vault_spec.fs_allow.is_empty(), "vault needs an allowlist");

    // Auth key was staged only for the bounded CLI run.
    let staged: Vec<_> = std::fs::read_dir(l.staging_dir())
        .map(|it| it.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    assert!(
        staged
            .iter()
            .all(|n| !n.to_string_lossy().starts_with("ts-authkey"))
    );

    stop.stop();
    let code = runner.join().unwrap();
    assert_eq!(code, 0);
    assert_eq!(host.signals_for("tailscaled"), vec![Signal::Term]);
    assert_eq!(host.signals_for("vault"), vec![Signal::Term]);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn serve_failure_refuses_boot_and_tears_down_tailscaled() {
    let root = scratch("serve-fail");
    let l = Layout::new(root.join("data"), root.join("state"));
    let gate = free_port();
    let vault = free_port();
    let cfg = settings(&l, base_pairs(gate, vault, true));
    let host = FakeHost::new();
    host.serve_status_ok.store(false, Ordering::SeqCst);
    let sup = Supervisor::new(cfg, deps(Arc::clone(&host), None)).expect("supervisor");
    let code = sup.run();
    assert_eq!(code, 1);
    assert!(
        host.specs_for("vaultwarden").is_empty(),
        "vault must not start"
    );
    assert_eq!(host.signals_for("tailscaled"), vec![Signal::Term]);
    assert!(
        host.specs_for("tailscale")
            .iter()
            .any(|s| s.args.iter().any(|a| a == "serve"))
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn tailscaled_death_tears_down_vault_and_exits_nonzero() {
    let root = scratch("tsd-death");
    let l = Layout::new(root.join("data"), root.join("state"));
    let cfg = settings(&l, base_pairs(free_port(), free_port(), false));
    let host = FakeHost::new();
    let sup = Supervisor::new(cfg, deps(Arc::clone(&host), None)).expect("supervisor");
    let runner = std::thread::spawn(move || sup.run());
    host.wait_vault_spawned(Duration::from_secs(5));
    host.force_tailscaled_exit(9);
    let code = runner.join().unwrap();
    assert_eq!(code, 1);
    assert!(
        host.signals_for("vault").contains(&Signal::Term),
        "vault must be torn down with tailscaled"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn final_persist_dumps_database_then_pushes_state() {
    let root = scratch("persist");
    let l = Layout::new(root.join("data"), root.join("state"));
    std::fs::create_dir_all(l.data_root()).unwrap();
    let conn = rusqlite::Connection::open(l.db_path()).unwrap();
    conn.execute_batch(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL); INSERT INTO items(value) VALUES ('x');",
    )
    .unwrap();
    drop(conn);
    std::fs::write(l.data_root().join("config.json"), b"config").unwrap();

    let gate = free_port();
    let vault = free_port();
    let mut pairs = base_pairs(gate, vault, false);
    pairs.extend([
        ("VH_S3_ENDPOINT".into(), "https://s3.example.test".into()),
        ("VH_S3_BUCKET".into(), "bucket".into()),
        ("VH_S3_PREFIX".into(), "team".into()),
        ("VH_S3_ACCESS_KEY".into(), "AKIA".into()),
        ("VH_S3_SECRET_KEY".into(), "secret".into()),
        ("VH_BACKUP_ENABLED".into(), "true".into()),
    ]);
    let cfg = settings(&l, pairs);
    let store = Arc::new(MemoryObjectStore::default());
    let host = FakeHost::new();
    let sup = Supervisor::new(
        cfg,
        deps(
            Arc::clone(&host),
            Some(Arc::clone(&store) as Arc<dyn ObjectStore>),
        ),
    )
    .expect("supervisor");
    let stop = sup.stop_handle();
    let runner = std::thread::spawn(move || sup.run());
    host.wait_vault_spawned(Duration::from_secs(5));
    stop.stop();
    let code = runner.join().unwrap();
    assert_eq!(code, 0);

    let ctx = Ctx::unbounded(vh_domain::ctx::Cancel::new());
    assert!(
        store
            .get_bytes("team/backup/manifest", 1 << 20, &ctx)
            .unwrap()
            .is_some(),
        "final backup tick must publish a manifest"
    );
    assert!(
        store
            .get_bytes("team/manifest", 1 << 20, &ctx)
            .unwrap()
            .is_some(),
        "final state push must publish a manifest"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn shutdown_waits_for_in_flight_reactor_task_before_final_persistence() {
    let root = scratch("shutdown-gate");
    let l = Layout::new(root.join("data"), root.join("state"));
    std::fs::create_dir_all(l.data_root()).unwrap();
    let conn = rusqlite::Connection::open(l.db_path()).unwrap();
    conn.execute_batch(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL); INSERT INTO items(value) VALUES ('x');",
    )
    .unwrap();
    drop(conn);

    let gate = free_port();
    let vault = free_port();
    let mut pairs = base_pairs(gate, vault, false);
    pairs.extend([
        ("VH_S3_ENDPOINT".into(), "https://s3.example.test".into()),
        ("VH_S3_BUCKET".into(), "bucket".into()),
        ("VH_S3_PREFIX".into(), "team".into()),
        ("VH_S3_ACCESS_KEY".into(), "AKIA".into()),
        ("VH_S3_SECRET_KEY".into(), "secret".into()),
        ("VH_BACKUP_ENABLED".into(), "true".into()),
    ]);
    let cfg = settings(&l, pairs);
    let armed = Arc::new(AtomicBool::new(false));
    let store = Arc::new(BlockingStore::new(Arc::clone(&armed)));
    let host = FakeHost::new();
    host.set_vault_spawn_flag(Arc::clone(&armed));
    let sup = Supervisor::new(
        cfg,
        deps(
            Arc::clone(&host),
            Some(Arc::clone(&store) as Arc<dyn ObjectStore>),
        ),
    )
    .expect("supervisor");
    let stop = sup.stop_handle();
    let runner = std::thread::spawn(move || sup.run());
    host.wait_vault_spawned(Duration::from_secs(5));
    store.wait_entered(Duration::from_secs(5));

    std::fs::write(l.data_root().join("config.json"), b"final-config").unwrap();
    let stop_started = Instant::now();
    stop.stop();
    std::thread::sleep(Duration::from_millis(2200));
    store.release();
    let code = runner.join().unwrap();
    assert_eq!(code, 0);
    assert!(
        stop_started.elapsed() >= Duration::from_millis(2200),
        "reactor task did not hold persistence past the stop window"
    );

    let ctx = Ctx::unbounded(vh_domain::ctx::Cancel::new());
    assert!(
        store
            .get_bytes("team/backup/manifest", 1 << 20, &ctx)
            .unwrap()
            .is_some(),
        "final backup tick must run after the in-flight reactor task releases"
    );
    assert!(
        store
            .get_bytes("team/manifest", 1 << 20, &ctx)
            .unwrap()
            .is_some(),
        "final state push must run after the in-flight reactor task releases"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn critical_restore_failure_with_existing_manifest_refuses_boot() {
    let root = scratch("critical-fail");
    let l = Layout::new(root.join("data"), root.join("state"));
    let gate = free_port();
    let vault = free_port();
    let mut pairs = base_pairs(gate, vault, false);
    pairs.extend([
        ("VH_S3_ENDPOINT".into(), "https://s3.example.test".into()),
        ("VH_S3_BUCKET".into(), "bucket".into()),
        ("VH_S3_PREFIX".into(), "team".into()),
        ("VH_S3_ACCESS_KEY".into(), "AKIA".into()),
        ("VH_S3_SECRET_KEY".into(), "secret".into()),
    ]);
    let cfg = settings(&l, pairs);
    let store = MemoryObjectStore::default();
    let ctx = Ctx::unbounded(vh_domain::ctx::Cancel::new());
    let hash = vh_platform::hash::sha256_bytes(b"cfg").unwrap();
    let manifest = format!("vh-sync-v1\n{hash} 3 vault/config.json\n");
    store
        .put_bytes("team/manifest", manifest.as_bytes(), &ctx)
        .unwrap();
    let host = FakeHost::new();
    let sup = Supervisor::new(
        cfg,
        deps(
            Arc::clone(&host),
            Some(Arc::new(store) as Arc<dyn ObjectStore>),
        ),
    )
    .expect("supervisor");
    let code = sup.run();
    assert_eq!(
        code, 1,
        "existing manifest with missing critical object must abort boot"
    );
    assert!(
        host.specs().is_empty(),
        "no child may start after failed critical restore"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn early_tailscaled_exit_aborts_boot_before_full_socket_wait() {
    let root = scratch("tsd-early");
    let l = Layout::new(root.join("data"), root.join("state"));
    let cfg = settings(&l, base_pairs(free_port(), free_port(), false));
    let host = FakeHost::new();
    host.tailscaled_exit_early.store(true, Ordering::SeqCst);
    let sup = Supervisor::new(cfg, deps(Arc::clone(&host), None)).expect("supervisor");
    let start = Instant::now();
    let code = sup.run();
    assert_eq!(code, 1);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "boot waited for the full socket timeout: {:?}",
        start.elapsed()
    );
    assert!(host.specs_for("vaultwarden").is_empty());
    assert!(
        !host
            .specs_for("tailscale")
            .iter()
            .any(|s| s.args.iter().any(|a| a == "up")),
        "tailscale up must not run after early tailscaled exit"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn boot_sweeps_stale_staging_files() {
    let root = scratch("stale-stage");
    let l = Layout::new(root.join("data"), root.join("state"));
    std::fs::create_dir_all(l.staging_dir()).unwrap();
    let stale = l.staging_dir().join("restore-stale.sqlite3");
    std::fs::write(&stale, b"partial").unwrap();
    let cfg = settings(&l, base_pairs(free_port(), free_port(), false));
    let host = FakeHost::new();
    let sup = Supervisor::new(cfg, deps(Arc::clone(&host), None)).expect("supervisor");
    let stop = sup.stop_handle();
    let runner = std::thread::spawn(move || sup.run());
    host.wait_vault_spawned(Duration::from_secs(5));
    stop.stop();
    assert_eq!(runner.join().unwrap(), 0);
    assert!(!stale.exists(), "stale staging file survived boot");
    let _ = std::fs::remove_dir_all(&root);
}
