//! On-demand lightweight local TCP NDJSON daemon (`ida-cli _daemon`) and client bridge.
//! Binds `127.0.0.1:0` with a per-launch CSPRNG bearer token, serves multiple projects,
//! and auto-exits after `daemon_idle_secs` with 0 active workers -> 0 MB RAM at rest.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::fingerprint::{canonical_path, display_path};
use crate::pool::ProjectPool;
use crate::win::{
    atomic_write_json, persistent_creation_flags, process_alive, random_hex,
    spawn_detached_no_inherit, AssetLock, NO_WINDOW_FLAGS,
};
use crate::worker::RuntimeConfig;

pub const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub pid: u32,
    pub port: u16,
    pub token: String,
    pub version: String,
    pub exe: String,
}

pub fn daemon_state_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("TEMP"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(base).join("ida-assistant")
}

pub fn daemon_info_path() -> PathBuf {
    daemon_state_dir().join("daemon.json")
}

pub fn read_daemon_info() -> Option<DaemonInfo> {
    let raw = fs::read_to_string(daemon_info_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

struct DaemonHub {
    cfg: RuntimeConfig,
    token: String,
    port: u16,
    projects: Mutex<HashMap<String, Arc<ProjectPool>>>,
    inflight: AtomicUsize,
    shutdown: AtomicBool,
    last_request: Mutex<Instant>,
}

impl DaemonHub {
    fn pool_for(&self, project_root: &str) -> Arc<ProjectPool> {
        let p = PathBuf::from(project_root);
        let key = canonical_path(&p);
        let mut map = self.projects.lock().unwrap();
        if let Some(existing) = map.get(&key) {
            return existing.clone();
        }
        let created = Arc::new(ProjectPool::new(p, self.cfg.clone()));
        map.insert(key, created.clone());
        created
    }

    fn dispatch(&self, req: &Value) -> Result<Value, String> {
        let cmd = req
            .get("cmd")
            .and_then(|v| v.as_str())
            .ok_or("missing cmd")?;
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        match cmd {
            "daemon_status" => {
                let projs: Vec<Value> = self
                    .projects
                    .lock()
                    .unwrap()
                    .values()
                    .map(|p| {
                        json!({
                            "project_root": display_path(&p.project_root),
                            "idle_seconds": p.last_activity.lock().unwrap().elapsed().as_secs(),
                        })
                    })
                    .collect();
                return Ok(json!({
                    "pid": std::process::id(),
                    "port": self.port,
                    "version": DAEMON_VERSION,
                    "ida_dir": display_path(&self.cfg.ida_dir),
                    "python_exe": display_path(&self.cfg.python_exe),
                    "worker_idle_seconds": self.cfg.worker_idle_secs,
                    "daemon_idle_seconds": self.cfg.daemon_idle_secs,
                    "projects": projs,
                }));
            }
            "daemon_stop" => {
                self.shutdown.store(true, Ordering::SeqCst);
                return Ok(json!({"stopping": true, "pid": std::process::id()}));
            }
            _ => {}
        }

        let project_root = req
            .get("project_root")
            .and_then(|v| v.as_str())
            .ok_or("missing project_root")?;
        let pool = self.pool_for(project_root);
        let session = req.get("session").and_then(|v| v.as_str());
        let target_path = req.get("path").and_then(|v| v.as_str());

        match cmd {
            "open" => {
                let path = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or("open requires path")?;
                let reset = params.get("reset").and_then(|v| v.as_bool()).unwrap_or(false);
                pool.open(path, session, reset)
            }
            "use" => pool.use_session(session, target_path),
            "current" => Ok(json!({
                "project_root": display_path(&pool.project_root),
                "session": pool.read_current_session(),
            })),
            "sessions" => pool.sessions_status(session),
            "status" => pool.analysis_status(session),
            "logs" => {
                let lines = params.get("lines").and_then(|v| v.as_u64()).unwrap_or(100) as usize;
                pool.logs(session, lines)
            }
            "rename" => {
                let old = params.get("old").and_then(|v| v.as_str()).ok_or("missing old")?;
                let new = params.get("new").and_then(|v| v.as_str()).ok_or("missing new")?;
                pool.rename_session(old, new)
            }
            "close" => {
                let save = params.get("save").and_then(|v| v.as_bool());
                pool.close_session(session, save)
            }
            "abort" => {
                let job_id = params.get("job_id").and_then(|v| v.as_str());
                pool.abort_session(session, job_id)
            }
            "worker_call" => {
                let method = params
                    .get("method")
                    .and_then(|v| v.as_str())
                    .ok_or("missing worker method")?;
                let args = params.get("args").cloned().unwrap_or_else(|| json!({}));
                let retry = params
                    .get("retry_read")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                pool.call_worker(session, target_path, method, args, retry)
            }
            other => Err(format!("unknown daemon command: {other}")),
        }
    }
}

pub fn run_daemon() -> i32 {
    let dir = daemon_state_dir();
    let _lock = match AssetLock::acquire(
        &dir,
        json!({"kind": "daemon", "version": DAEMON_VERSION}),
        "daemon.lock",
        "ida-cli daemon",
    ) {
        Ok(l) => l,
        Err(_) => return 0, // Another daemon already won startup race.
    };

    let cfg = match RuntimeConfig::discover() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("daemon config error: {e}");
            return 1;
        }
    };

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("daemon bind failed: {e}");
            return 1;
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let _ = listener.set_nonblocking(true);

    let token = random_hex(16);
    let exe = std::env::current_exe()
        .map(|p| display_path(&p))
        .unwrap_or_default();
    let info = DaemonInfo {
        pid: std::process::id(),
        port,
        token: token.clone(),
        version: DAEMON_VERSION.to_string(),
        exe,
    };
    if let Err(e) = atomic_write_json(&daemon_info_path(), &info) {
        eprintln!("write daemon.json failed: {e}");
        return 1;
    }

    let hub = Arc::new(DaemonHub {
        cfg,
        token,
        port,
        projects: Mutex::new(HashMap::new()),
        inflight: AtomicUsize::new(0),
        shutdown: AtomicBool::new(false),
        last_request: Mutex::new(Instant::now()),
    });

    // Background idle reaper + auto-shutdown thread.
    let reaper_hub = hub.clone();
    let reaper = thread::spawn(move || {
        while !reaper_hub.shutdown.load(Ordering::SeqCst) {
            for _ in 0..30 {
                if reaper_hub.shutdown.load(Ordering::SeqCst) {
                    return;
                }
                thread::sleep(Duration::from_millis(500));
            }
            let pools: Vec<Arc<ProjectPool>> = reaper_hub
                .projects
                .lock()
                .unwrap()
                .values()
                .cloned()
                .collect();
            let mut active_workers = 0usize;
            for p in &pools {
                active_workers += p.reap();
            }
            let idle_secs = reaper_hub.last_request.lock().unwrap().elapsed().as_secs();
            if active_workers == 0
                && reaper_hub.inflight.load(Ordering::SeqCst) == 0
                && idle_secs >= reaper_hub.cfg.daemon_idle_secs
            {
                reaper_hub.shutdown.store(true, Ordering::SeqCst);
                return;
            }
        }
    });

    while !hub.shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let h = hub.clone();
                thread::spawn(move || handle_client(h, stream));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    // Graceful cleanup of all workers before exit.
    let pools: Vec<Arc<ProjectPool>> = hub.projects.lock().unwrap().drain().map(|(_, v)| v).collect();
    for p in pools {
        p.shutdown_all();
    }
    let _ = fs::remove_file(daemon_info_path());
    let _ = reaper.join();
    0
}

fn handle_client(hub: Arc<DaemonHub>, mut stream: TcpStream) {
    let _ = stream.set_nonblocking(false);
    hub.inflight.fetch_add(1, Ordering::SeqCst);
    *hub.last_request.lock().unwrap() = Instant::now();

    let Ok(cloned) = stream.try_clone() else {
        hub.inflight.fetch_sub(1, Ordering::SeqCst);
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut line = String::new();
    let resp = match reader.read_line(&mut line) {
        Ok(0) => None,
        Ok(_) => {
            let parsed: Result<Value, _> = serde_json::from_str(line.trim());
            match parsed {
                Err(e) => Some(json!({"ok": false, "error": format!("invalid request JSON: {e}")})),
                Ok(req) => {
                    let tok = req.get("token").and_then(|v| v.as_str()).unwrap_or("");
                    if tok != hub.token {
                        Some(json!({"ok": false, "error": "UNAUTHORIZED"}))
                    } else {
                        match hub.dispatch(&req) {
                            Ok(val) => Some(json!({"ok": true, "result": val})),
                            Err(err) => Some(json!({"ok": false, "error": err})),
                        }
                    }
                }
            }
        }
        Err(e) => Some(json!({"ok": false, "error": format!("read error: {e}")})),
    };

    if let Some(payload) = resp {
        if let Ok(text) = serde_json::to_string(&payload) {
            let _ = stream.write_all(text.as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
        }
    }

    *hub.last_request.lock().unwrap() = Instant::now();
    hub.inflight.fetch_sub(1, Ordering::SeqCst);
}

fn try_send(info: &DaemonInfo, req: &mut Value) -> Result<Value, String> {
    if let Some(obj) = req.as_object_mut() {
        obj.insert("token".into(), json!(info.token));
    }
    let mut stream = TcpStream::connect(("127.0.0.1", info.port))
        .map_err(|e| format!("CONNECT_FAILED: {e}"))?;
    let line = serde_json::to_string(req).map_err(|e| format!("encode req: {e}"))?;
    stream
        .write_all(line.as_bytes())
        .and_then(|_| stream.write_all(b"\n"))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("send req failed: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("read resp failed: {e}"))?;
    let resp: Value = serde_json::from_str(resp_line.trim())
        .map_err(|e| format!("invalid daemon response: {e}"))?;
    if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    } else {
        Err(resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("daemon request failed")
            .to_string())
    }
}

/// Connect to the running daemon or transparently auto-start it on demand.
pub fn call_daemon(mut req: Value, auto_start: bool) -> Result<Value, String> {
    if let Some(info) = read_daemon_info() {
        if info.version == DAEMON_VERSION && process_alive(info.pid) {
            match try_send(&info, &mut req) {
                Ok(v) => return Ok(v),
                Err(e) if !e.starts_with("CONNECT_FAILED:") => return Err(e),
                Err(_) => {}
            }
        }
    }
    if !auto_start {
        return Err("daemon is not running".into());
    }
    spawn_daemon()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(info) = read_daemon_info() {
            if info.version == DAEMON_VERSION && process_alive(info.pid) {
                match try_send(&info, &mut req) {
                    Ok(v) => return Ok(v),
                    Err(e) if !e.starts_with("CONNECT_FAILED:") => return Err(e),
                    Err(_) => {}
                }
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err("timed out waiting for ida-cli daemon to start".into())
}

fn spawn_daemon() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let flags = persistent_creation_flags().unwrap_or(NO_WINDOW_FLAGS);
    spawn_detached_no_inherit(&exe, &["_daemon"], None, flags)?;
    Ok(())
}
