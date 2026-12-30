//! Runtime path discovery (IDA 9.4, raw CPython, worker scripts) and NDJSON
//! child-process client for `worker/idalib_worker.py`.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::fingerprint::display_path;
use crate::win::{kill_process_tree, NO_WINDOW_FLAGS};

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub ida_dir: PathBuf,
    pub idalib_python: PathBuf,
    pub python_exe: PathBuf,
    pub worker_dir: PathBuf,
    pub max_sessions: usize,
    pub max_workers: usize,
    pub worker_idle_secs: u64,
    pub daemon_idle_secs: u64,
    pub startup_timeout_secs: u64,
    pub call_timeout_secs: u64,
    pub analysis_timeout_secs: f64,
}

impl RuntimeConfig {
    pub fn discover() -> Result<Self, String> {
        let ida_dir = discover_ida_dir()?;
        let idalib_python = ida_dir.join("idalib").join("python");
        if !idalib_python.is_dir() {
            return Err(format!(
                "idalib python directory not found: {}",
                idalib_python.display()
            ));
        }
        let python_exe = discover_python_exe()?;
        let worker_dir = discover_worker_dir()?;
        Ok(Self {
            ida_dir,
            idalib_python,
            python_exe,
            worker_dir,
            max_sessions: env_usize("IDA_ASSISTANT_MAX_SESSIONS", 8),
            max_workers: env_usize("IDA_ASSISTANT_MAX_WORKERS", 3),
            worker_idle_secs: env_u64("IDA_ASSISTANT_WORKER_IDLE", 60),
            daemon_idle_secs: env_u64("IDA_ASSISTANT_DAEMON_IDLE", 180),
            startup_timeout_secs: env_u64("IDA_ASSISTANT_STARTUP_TIMEOUT", 180),
            call_timeout_secs: env_u64("IDA_ASSISTANT_CALL_TIMEOUT", 270),
            analysis_timeout_secs: std::env::var("IDA_ASSISTANT_ANALYSIS_TIMEOUT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0),
        })
    }

    pub fn worker_script(&self) -> PathBuf {
        self.worker_dir.join("idalib_worker.py")
    }

    pub fn batch_script(&self) -> PathBuf {
        self.worker_dir.join("ida_batch_exit.py")
    }
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

fn discover_ida_dir() -> Result<PathBuf, String> {
    if let Ok(v) = std::env::var("IDA_ASSISTANT_IDA_DIR") {
        let p = PathBuf::from(v.trim());
        if p.is_dir() {
            return Ok(p);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let cfg = PathBuf::from(&appdata)
            .join("Hex-Rays")
            .join("IDA Pro")
            .join("ida-config.json");
        if let Ok(raw) = fs::read_to_string(&cfg) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(dir) = val
                    .get("Paths")
                    .and_then(|p| p.get("ida-install-dir"))
                    .and_then(|v| v.as_str())
                {
                    let p = PathBuf::from(dir);
                    if p.is_dir() {
                        return Ok(p);
                    }
                }
            }
        }
    }
    for candidate in [
        r"C:\Program Files\IDA Professional 9.4",
        r"C:\Program Files\IDA Professional 9.3",
        r"C:\Program Files\IDA Professional 9.2",
        r"C:\Program Files\IDA Professional 9.1",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_dir() {
            return Ok(p);
        }
    }
    Err("IDA Professional directory not found; set IDA_ASSISTANT_IDA_DIR".into())
}

/// Prefer a direct CPython binary (no uv trampoline shim) compatible with IDA 9.4 idalib.
fn discover_python_exe() -> Result<PathBuf, String> {
    if let Ok(v) = std::env::var("IDA_ASSISTANT_PYTHON") {
        let p = PathBuf::from(v.trim());
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let uv_py = PathBuf::from(&appdata).join("uv").join("python");
        if let Ok(entries) = fs::read_dir(&uv_py) {
            let mut dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            // Prefer 3.13, then 3.11, then 3.14, then 3.12 (direct real CPython binary).
            for prefix in ["cpython-3.13.", "cpython-3.11.", "cpython-3.14.", "cpython-3.12."] {
                for d in &dirs {
                    let name = d.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if name.starts_with(prefix) {
                        let exe = d.join("python.exe");
                        if exe.is_file() {
                            return Ok(exe);
                        }
                    }
                }
            }
        }
    }
    // Fallback to python.exe on PATH
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let exe = dir.join("python.exe");
            if exe.is_file() {
                return Ok(exe);
            }
        }
    }
    Err("Python 3.11+ interpreter not found; set IDA_ASSISTANT_PYTHON".into())
}

fn discover_worker_dir() -> Result<PathBuf, String> {
    if let Ok(v) = std::env::var("IDA_ASSISTANT_WORKER_DIR") {
        let p = PathBuf::from(v.trim());
        if p.join("idalib_worker.py").is_file() {
            return Ok(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidates = [
                dir.join("ida-cli-worker"),
                dir.join("worker"),
                dir.join("..").join("..").join("..").join("worker"),
                dir.join("..").join("..").join("worker"),
            ];
            for c in candidates {
                if c.join("idalib_worker.py").is_file() {
                    return Ok(fs::canonicalize(&c).unwrap_or(c));
                }
            }
        }
    }
    Err("idalib_worker.py not found; place ida-cli-worker/ next to ida-cli.exe or set IDA_ASSISTANT_WORKER_DIR".into())
}

pub struct WorkerProcess {
    pub pid: u32,
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Result<String, String>>,
    next_id: u64,
    pub tainted: bool,
    pub flushing: bool,
}

impl WorkerProcess {
    pub fn spawn(
        cfg: &RuntimeConfig,
        session_id: &str,
        session_dir: &Path,
        database_dir: &Path,
    ) -> Result<Self, String> {
        fs::create_dir_all(session_dir).map_err(|e| format!("mkdir session_dir: {e}"))?;
        let ida_user = session_dir.join("ida-user");
        fs::create_dir_all(&ida_user).map_err(|e| format!("mkdir ida-user: {e}"))?;
        let pid_file = session_dir.join("worker.pid");
        let _ = fs::remove_file(&pid_file);
        let stderr_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(session_dir.join("worker.stderr.log"))
            .map_err(|e| format!("open worker.stderr.log: {e}"))?;

        let mut child = Command::new(&cfg.python_exe)
            .args([
                "-u",
                &display_path(&cfg.worker_script()),
                "--session-id",
                session_id,
                "--session-dir",
                &display_path(session_dir),
                "--database-dir",
                &display_path(database_dir),
                "--ida-user-dir",
                &display_path(&ida_user),
                "--pid-file",
                &display_path(&pid_file),
                "--ida-dir",
                &display_path(&cfg.ida_dir),
                "--idalib-python",
                &display_path(&cfg.idalib_python),
            ])
            .current_dir(session_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr_file))
            .creation_flags(NO_WINDOW_FLAGS)
            .spawn()
            .map_err(|e| format!("spawn idalib_worker failed: {e}"))?;

        let pid = child.id();
        let stdin = child.stdin.take().ok_or("worker stdin unavailable")?;
        let stdout = child.stdout.take().ok_or("worker stdout unavailable")?;
        let (tx, rx) = mpsc::channel::<Result<String, String>>();

        thread::Builder::new()
            .name(format!("worker-rx-{session_id}"))
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) => {
                            let _ = tx.send(Err("worker closed stdout".into()));
                            break;
                        }
                        Ok(_) => {
                            let trimmed = line.trim().to_string();
                            if trimmed.is_empty() {
                                continue;
                            }
                            if tx.send(Ok(trimmed)).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(format!("worker stdout read error: {e}")));
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn reader thread failed: {e}"))?;

        let mut proc = Self {
            pid,
            child,
            stdin,
            rx,
            next_id: 1,
            tainted: false,
            flushing: false,
        };

        // Wait for ready banner from worker.
        let banner = proc
            .rx
            .recv_timeout(Duration::from_secs(cfg.startup_timeout_secs))
            .map_err(|_| {
                proc.force_kill();
                format!(
                    "worker {session_id:?} did not become ready within {}s; see {}/worker.stderr.log",
                    cfg.startup_timeout_secs,
                    session_dir.display()
                )
            })?
            .map_err(|e| {
                proc.force_kill();
                format!("worker {session_id:?} exited during startup: {e}")
            })?;

        let parsed: Value = serde_json::from_str(&banner).map_err(|e| {
            proc.force_kill();
            format!("invalid worker ready banner ({e}): {banner}")
        })?;
        if parsed.get("event").and_then(|v| v.as_str()) != Some("ready") {
            proc.force_kill();
            return Err(format!("unexpected worker banner: {banner}"));
        }
        Ok(proc)
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn call(&mut self, method: &str, params: Value, timeout_secs: u64) -> Result<Value, String> {
        if self.tainted && method != "shutdown" && method != "close_file" {
            return Err("WORKER_DRAINING: previous timed-out call still owns worker".into());
        }
        let req_id = self.next_id;
        self.next_id += 1;
        if method == "shutdown" || method == "close_file" {
            self.flushing = true;
        }
        let line = serde_json::to_string(&json!({
            "id": req_id,
            "method": method,
            "params": params,
        }))
        .map_err(|e| format!("serialize request: {e}"))?;

        self.stdin
            .write_all(line.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| {
                self.tainted = true;
                format!("worker write failed: {e}")
            })?;

        let resp_raw = if timeout_secs == 0 {
            self.rx
                .recv()
                .map_err(|_| "worker channel disconnected".to_string())?
        } else {
            self.rx
                .recv_timeout(Duration::from_secs(timeout_secs))
                .map_err(|_| {
                    self.tainted = true;
                    format!(
                        "worker call {method:?} timed out after {timeout_secs}s; \
                         cancellation is not rollback"
                    )
                })?
        }
        .map_err(|e| {
            self.tainted = true;
            e
        })?;

        if method == "shutdown" || method == "close_file" {
            self.flushing = false;
        }
        let resp: Value =
            serde_json::from_str(&resp_raw).map_err(|e| format!("invalid worker JSON: {e}"))?;
        if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            Ok(resp.get("result").cloned().unwrap_or(Value::Null))
        } else {
            let msg = resp
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
                .unwrap_or("worker tool failed");
            Err(msg.to_string())
        }
    }

    pub fn shutdown_graceful(&mut self, save: Option<bool>) -> Result<Value, String> {
        let res = self.call("shutdown", json!({"save": save}), 0)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if !self.is_alive() {
                return Ok(res);
            }
            thread::sleep(Duration::from_millis(50));
        }
        self.force_kill();
        Ok(res)
    }

    pub fn force_kill(&mut self) {
        if self.flushing {
            return;
        }
        let _ = self.child.kill();
        kill_process_tree(self.pid);
        let _ = self.child.wait();
    }
}
