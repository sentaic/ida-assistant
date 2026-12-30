//! Per-project `.ida` session pool & multi-project manager inside the daemon.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::fingerprint::{canonical_path, display_path, quick_fingerprint, same_content, Fingerprint};
use crate::state::{
    abort_marker_path, ensure_supported_project_root, load_analyses, normalize_wsl_or_win_path,
    now_unix, prune_inactive_recovery, prune_recovery, quarantine_sidecars, read_job,
    remove_database_family, validate_session_name, verify_database_fingerprint, write_job,
    write_manifest, Analysis, CHECK_INTERVAL_SECONDS,
};
use crate::win::{
    persistent_creation_flags, process_alive, random_hex, spawn_detached_no_inherit,
    terminate_named_job, AssetLock, LockError,
};
use crate::worker::{RuntimeConfig, WorkerProcess};

const ACTIVE_PHASES: [&str; 4] = ["launching", "queued", "analyzing", "publishing"];
const TERMINAL_PHASES: [&str; 3] = ["ready", "failed", "aborted"];

struct SessionRuntime {
    analysis: Analysis,
    session_dir: PathBuf,
    database_dir: PathBuf,
    worker: Option<WorkerProcess>,
    worker_lock: Option<AssetLock>,
    last_used: Instant,
    restarts: u32,
    last_error: Option<String>,
}

impl SessionRuntime {
    fn retire(&mut self, graceful: bool, save: Option<bool>) -> Result<Value, String> {
        let mut res = json!({"closed": false, "save": false});
        if let Some(mut w) = self.worker.take() {
            if graceful && !w.tainted {
                res = w.shutdown_graceful(save)?;
            } else {
                w.force_kill();
            }
            if res.get("save").and_then(|v| v.as_bool()) == Some(true) {
                if !self.analysis.external_database {
                    if let Ok(fp) = quick_fingerprint(&self.analysis.database) {
                        if let Some(mut job) = read_job(&self.session_dir) {
                            if job.get("phase").and_then(|v| v.as_str()) == Some("ready") {
                                job["database_fingerprint"] =
                                    serde_json::to_value(&fp).unwrap_or(Value::Null);
                                let _ = write_job(&self.session_dir, job);
                            }
                        }
                    }
                    prune_recovery(&self.analysis.database, true);
                }
            } else if !self.analysis.external_database {
                prune_recovery(&self.analysis.database, false);
            }
        }
        if let Some(mut lk) = self.worker_lock.take() {
            lk.release();
        }
        Ok(res)
    }
}

pub struct ProjectPool {
    pub project_root: PathBuf,
    pub state_dir: PathBuf,
    cfg: RuntimeConfig,
    analyses: Mutex<HashMap<String, Analysis>>,
    sessions: Mutex<HashMap<String, Arc<Mutex<SessionRuntime>>>>,
    next_cleanup: Mutex<Instant>,
    pub last_activity: Mutex<Instant>,
}

impl ProjectPool {
    pub fn new(project_root: PathBuf, cfg: RuntimeConfig) -> Self {
        let state_dir = project_root.join(".ida");
        let analyses = load_analyses(&state_dir);
        Self {
            project_root,
            state_dir,
            cfg,
            analyses: Mutex::new(analyses),
            sessions: Mutex::new(HashMap::new()),
            next_cleanup: Mutex::new(Instant::now() + Duration::from_secs(CHECK_INTERVAL_SECONDS)),
            last_activity: Mutex::new(Instant::now()),
        }
    }

    fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    fn databases_dir(&self) -> PathBuf {
        self.state_dir.join("databases")
    }

    fn sessions_dir(&self) -> PathBuf {
        self.state_dir.join("sessions")
    }

    fn current_file(&self) -> PathBuf {
        self.state_dir.join("current-session")
    }

    pub fn read_current_session(&self) -> Option<String> {
        fs::read_to_string(self.current_file())
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn write_current_session(&self, session: Option<&str>) {
        let path = self.current_file();
        match session {
            Some(s) => {
                let _ = fs::create_dir_all(&self.state_dir);
                let _ = fs::write(&path, s);
            }
            None => {
                let _ = fs::remove_file(&path);
            }
        }
    }

    fn refresh_analyses(&self) {
        let disk = load_analyses(&self.state_dir);
        let mut map = self.analyses.lock().unwrap();
        let active_names: std::collections::HashSet<String> =
            self.sessions.lock().unwrap().keys().cloned().collect();
        for (k, v) in disk {
            if !active_names.contains(&k) {
                map.insert(k, v);
            }
        }
    }

    fn resolve_source(&self, raw: &str) -> Result<PathBuf, String> {
        let mut p = normalize_wsl_or_win_path(raw);
        if !p.is_absolute() {
            p = self.project_root.join(&p);
        }
        let resolved = fs::canonicalize(&p).map_err(|e| {
            format!(
                "SOURCE_READ_FAILED: cannot resolve {}; os_error={:?}",
                p.display(),
                e.raw_os_error()
            )
        })?;
        let canon = canonical_path(&resolved);
        for reserved in [self.databases_dir(), self.sessions_dir()] {
            let r = canonical_path(&reserved);
            if canon == r || canon.starts_with(&format!("{r}\\")) {
                return Err(format!(
                    "managed path {} cannot be opened as an input; select its session instead",
                    reserved.display()
                ));
            }
        }
        if !resolved.is_file() {
            return Err(format!("input is not a file: {}", resolved.display()));
        }
        Ok(PathBuf::from(display_path(&resolved)))
    }

    fn find_analysis_named(&self, name: &str) -> Result<Analysis, String> {
        self.refresh_analyses();
        let map = self.analyses.lock().unwrap();
        if let Some(a) = map.get(name) {
            return Ok(a.clone());
        }
        if let Ok(raw) = fs::read_to_string(self.state_dir.join("renames.json")) {
            if let Ok(renames) = serde_json::from_str::<HashMap<String, String>>(&raw) {
                if let Some(new_name) = renames.get(name) {
                    return Err(format!("SESSION_RENAMED: {name:?} is now {new_name:?}"));
                }
            }
        }
        Err(format!("SESSION_NOT_FOUND: {name:?}; run `ida-cli sessions`"))
    }

    pub fn resolve_session_name(
        &self,
        session: Option<&str>,
        path: Option<&str>,
    ) -> Result<String, String> {
        if let Some(s) = session {
            return Ok(s.to_string());
        }
        if let Some(p) = path {
            let src = self.resolve_source(p)?;
            let key = canonical_path(&src);
            self.refresh_analyses();
            let map = self.analyses.lock().unwrap();
            if let Some(a) = map.values().find(|a| a.source_key() == key) {
                return Ok(a.session.clone());
            }
            return Err(format!(
                "PATH_NOT_ANALYZED: {}; run `ida-cli open <path>` first",
                src.display()
            ));
        }
        self.read_current_session().ok_or_else(|| {
            "NO_ACTIVE_SESSION: pass `-s <session>` or run `ida-cli open` / `ida-cli use` first"
                .into()
        })
    }

    pub fn open(
        &self,
        raw_path: &str,
        requested_session: Option<&str>,
        reset_if_changed: bool,
    ) -> Result<Value, String> {
        self.touch();
        ensure_supported_project_root(&self.project_root)?;
        let source = self.resolve_source(raw_path)?;
        let fp = quick_fingerprint(&source)?;
        let source_key = canonical_path(&source);

        let reg_lock = AssetLock::acquire(
            &self.state_dir,
            json!({"operation": "open", "source": display_path(&source)}),
            "registry.lock",
            "project registry",
        )
        .map_err(|e| e.to_string())?;

        let (analysis, reused, requested_ignored, changed) = {
            self.refresh_analyses();
            let mut map = self.analyses.lock().unwrap();
            if let Some(existing) = map.values_mut().find(|a| a.source_key() == source_key) {
                let req_ignored = requested_session.is_some_and(|s| s != existing.session);
                let changed = !same_content(&existing.fingerprint, &fp);
                if changed && !reset_if_changed {
                    return Err(format!(
                        "SOURCE_CHANGED: {} belongs to session {:?}; pass `--reset` to rebuild",
                        source.display(),
                        existing.session
                    ));
                }
                if changed {
                    existing.fingerprint = fp.clone();
                    existing.updated_at = now_unix();
                }
                let cloned = existing.clone();
                write_manifest(&self.state_dir, &cloned)?;
                (cloned, true, req_ignored, changed)
            } else {
                let name = choose_session_name(requested_session, &source, &map)?;
                let ext = source
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| matches!(e.to_ascii_lowercase().as_str(), "i64" | "idb"))
                    .unwrap_or(false);
                let database = if ext {
                    source.clone()
                } else {
                    self.databases_dir().join(&name).join(format!("{name}.i64"))
                };
                let now = now_unix();
                let a = Analysis {
                    session: name.clone(),
                    source: source.clone(),
                    fingerprint: fp.clone(),
                    database,
                    external_database: ext,
                    created_at: now,
                    updated_at: now,
                    renamed_from: Vec::new(),
                };
                write_manifest(&self.state_dir, &a)?;
                map.insert(name, a.clone());
                (a, false, false, false)
            }
        };
        drop(reg_lock);

        self.write_current_session(Some(&analysis.session));

        let result = if analysis.external_database {
            json!({
                "phase": "ready",
                "database_ready": true,
                "legacy_ready": true,
                "deferred": true,
            })
        } else {
            if reset_if_changed {
                if let Some(rt) = self.sessions.lock().unwrap().get(&analysis.session).cloned() {
                    let _ = rt.lock().unwrap().retire(false, Some(false));
                }
            }
            let force = reset_if_changed && (changed || analysis.database.is_file());
            self.start_analysis_job(&analysis, force)?
        };

        Ok(json!({
            "session": analysis.session,
            "source": display_path(&analysis.source),
            "database": display_path(&analysis.database),
            "reused": reused,
            "requested_session_ignored": requested_ignored,
            "active": true,
            "result": result,
        }))
    }

    pub fn use_session(&self, session: Option<&str>, path: Option<&str>) -> Result<Value, String> {
        self.touch();
        let name = self.resolve_session_name(session, path)?;
        let analysis = self.find_analysis_named(&name)?;
        let current_fp = quick_fingerprint(&analysis.source)?;
        if !same_content(&analysis.fingerprint, &current_fp) {
            return Err(format!(
                "SOURCE_CHANGED: {} belongs to session {:?}; pass `open --reset` to rebuild",
                analysis.source.display(),
                analysis.session
            ));
        }
        self.write_current_session(Some(&analysis.session));
        Ok(json!({
            "session": analysis.session,
            "source": display_path(&analysis.source),
            "database": display_path(&analysis.database),
            "active": true,
            "analysis": self.job_snapshot(&analysis),
        }))
    }

    pub fn rename_session(&self, session: &str, new_name: &str) -> Result<Value, String> {
        self.touch();
        validate_session_name(new_name)?;
        let analysis = self.find_analysis_named(session)?;
        let snap = self.job_snapshot(&analysis);
        let phase = snap.get("phase").and_then(|v| v.as_str()).unwrap_or("");
        if ACTIVE_PHASES.contains(&phase) {
            return Err(format!("analysis job for {session:?} is active; wait or abort first"));
        }
        if session == new_name {
            return Ok(analysis.to_json_row());
        }
        if self.analyses.lock().unwrap().contains_key(new_name)
            || self.databases_dir().join(new_name).exists()
        {
            return Err(format!("SESSION_CONFLICT: {new_name:?} already exists"));
        }
        if let Some(rt) = self.sessions.lock().unwrap().remove(session) {
            rt.lock().unwrap().retire(true, None)?;
        }
        let _reg = AssetLock::acquire(
            &self.state_dir,
            json!({"operation": "rename", "session": session}),
            "registry.lock",
            "project registry",
        )
        .map_err(|e| e.to_string())?;
        let old_db_dir = self.databases_dir().join(session);
        let old_sess_dir = self.sessions_dir().join(session);
        let new_db_dir = self.databases_dir().join(new_name);
        let new_sess_dir = self.sessions_dir().join(new_name);
        {
            let _guard = AssetLock::acquire(
                &old_db_dir,
                json!({"operation": "rename", "session": session}),
                "worker.lock",
                "session IDB",
            )
            .map_err(|e| e.to_string())?;
        }
        if old_db_dir.exists() {
            fs::rename(&old_db_dir, &new_db_dir).map_err(|e| format!("rename db dir: {e}"))?;
        }
        if old_sess_dir.exists() {
            fs::rename(&old_sess_dir, &new_sess_dir)
                .map_err(|e| format!("rename session dir: {e}"))?;
        }
        let mut updated = analysis.clone();
        if !updated.external_database {
            if let Some(fname) = updated.database.file_name() {
                updated.database = new_db_dir.join(fname);
            }
        }
        updated.renamed_from.push(session.to_string());
        updated.session = new_name.to_string();
        updated.updated_at = now_unix();
        write_manifest(&self.state_dir, &updated)?;

        let renames_path = self.state_dir.join("renames.json");
        let mut renames: HashMap<String, String> = fs::read_to_string(&renames_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        renames.insert(session.to_string(), new_name.to_string());
        let _ = crate::win::atomic_write_json(&renames_path, &renames);

        {
            let mut map = self.analyses.lock().unwrap();
            map.remove(session);
            map.insert(new_name.to_string(), updated.clone());
        }
        if self.read_current_session().as_deref() == Some(session) {
            self.write_current_session(Some(new_name));
        }
        Ok(json!({
            "old_session": session,
            "session": new_name,
            "database": display_path(&updated.database),
        }))
    }

    pub fn close_session(&self, session: Option<&str>, save: Option<bool>) -> Result<Value, String> {
        self.touch();
        let name = self.resolve_session_name(session, None)?;
        let _ = self.find_analysis_named(&name)?;
        let worker_res = if let Some(rt) = self.sessions.lock().unwrap().remove(&name) {
            rt.lock().unwrap().retire(true, save)?
        } else {
            json!({"closed": false, "reason": "worker is not running"})
        };
        if self.read_current_session().as_deref() == Some(name.as_str()) {
            self.write_current_session(None);
        }
        Ok(json!({
            "session": name,
            "active": false,
            "worker": worker_res,
        }))
    }

    pub fn abort_session(
        &self,
        session: Option<&str>,
        expected_job_id: Option<&str>,
    ) -> Result<Value, String> {
        self.touch();
        let name = self.resolve_session_name(session, None)?;
        let analysis = self.find_analysis_named(&name)?;
        let snap = self.job_snapshot(&analysis);
        let phase = snap.get("phase").and_then(|v| v.as_str()).unwrap_or("");
        if ACTIVE_PHASES.contains(&phase) {
            let actual_id = snap
                .get("job")
                .and_then(|j| j.get("job_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if let Some(exp) = expected_job_id {
                if exp != actual_id {
                    return Ok(json!({
                        "session": analysis.session,
                        "aborted": false,
                        "reason": "job_id_mismatch",
                        "expected_job_id": exp,
                        "current_job_id": actual_id,
                    }));
                }
            }
            return self.abort_analysis_job(&analysis, &actual_id);
        }
        if let Some(rt) = self.sessions.lock().unwrap().remove(&analysis.session) {
            let mut guard = rt.lock().unwrap();
            if let Some(w) = guard.worker.as_ref() {
                if w.flushing {
                    return Err(
                        "FLUSH_IN_PROGRESS: refusing to abort while database save is running"
                            .into(),
                    );
                }
            }
            let _ = guard.retire(false, Some(false));
            return Ok(json!({"session": analysis.session, "aborted": true}));
        }
        Ok(json!({"session": analysis.session, "aborted": false, "reason": "not running"}))
    }

    pub fn sessions_status(&self, filter_session: Option<&str>) -> Result<Value, String> {
        self.touch();
        self.refresh_analyses();
        let analyses: Vec<Analysis> = {
            let map = self.analyses.lock().unwrap();
            if let Some(s) = filter_session {
                vec![map
                    .get(s)
                    .cloned()
                    .ok_or_else(|| format!("SESSION_NOT_FOUND: {s:?}"))?]
            } else {
                let mut v: Vec<Analysis> = map.values().cloned().collect();
                v.sort_by(|a, b| a.session.cmp(&b.session));
                v
            }
        };
        let mut rows = serde_json::Map::new();
        let mut worker_count = 0usize;
        for a in analyses {
            let row = self.status_row(&a);
            if row.get("worker_running").and_then(|v| v.as_bool()) == Some(true) {
                worker_count += 1;
            }
            rows.insert(a.session.clone(), row);
        }
        Ok(json!({
            "project_root": display_path(&self.project_root),
            "state_dir": display_path(&self.state_dir),
            "current_session": self.read_current_session(),
            "workers": worker_count,
            "sessions": rows,
        }))
    }

    pub fn analysis_status(&self, session: Option<&str>) -> Result<Value, String> {
        self.touch();
        let name = self.resolve_session_name(session, None)?;
        let analysis = self.find_analysis_named(&name)?;
        Ok(json!({
            "session": analysis.session,
            "analysis": self.job_snapshot(&analysis),
            "scheduler": self.status_row(&analysis),
        }))
    }

    pub fn logs(&self, session: Option<&str>, lines: usize) -> Result<Value, String> {
        self.touch();
        let name = self.resolve_session_name(session, None)?;
        let analysis = self.find_analysis_named(&name)?;
        let sdir = self.sessions_dir().join(&analysis.session);
        let max_lines = lines.clamp(1, 1000);
        let tail = |p: PathBuf| -> Vec<String> {
            fs::read_to_string(p)
                .map(|raw| {
                    let all: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
                    let start = all.len().saturating_sub(max_lines);
                    all[start..].to_vec()
                })
                .unwrap_or_default()
        };
        Ok(json!({
            "session": analysis.session,
            "events": tail(sdir.join("events.jsonl")),
            "bootstrap": tail(sdir.join("bootstrap.log")),
            "worker_stderr": tail(sdir.join("worker.stderr.log")),
        }))
    }

    pub fn call_worker(
        &self,
        session: Option<&str>,
        path: Option<&str>,
        method: &str,
        params: Value,
        retry_read: bool,
    ) -> Result<Value, String> {
        self.touch();
        ensure_supported_project_root(&self.project_root)?;
        let name = self.resolve_session_name(session, path)?;
        let analysis = self.find_analysis_named(&name)?;
        self.require_ready(&analysis)?;

        let rt = self.get_or_create_runtime(&analysis)?;
        let mut guard = rt.lock().unwrap();
        let attempts = if retry_read { 2 } else { 1 };
        for attempt in 0..attempts {
            self.ensure_worker(&mut guard)?;
            let call_res = guard
                .worker
                .as_mut()
                .ok_or("worker missing")?
                .call(method, params.clone(), self.cfg.call_timeout_secs);
            guard.last_used = Instant::now();
            match call_res {
                Ok(v) => return Ok(v),
                Err(err) => {
                    let broken = guard
                        .worker
                        .as_mut()
                        .map(|w| w.tainted || !w.is_alive())
                        .unwrap_or(true);
                    guard.last_error = Some(err.clone());
                    if broken {
                        let _ = guard.retire(false, Some(false));
                        if attempt + 1 < attempts {
                            guard.restarts += 1;
                            continue;
                        }
                    }
                    return Err(err);
                }
            }
        }
        Err("unreachable".into())
    }

    fn get_or_create_runtime(&self, analysis: &Analysis) -> Result<Arc<Mutex<SessionRuntime>>, String> {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(rt) = sessions.get(&analysis.session) {
            return Ok(rt.clone());
        }
        if sessions.len() >= self.cfg.max_sessions {
            return Err(format!(
                "QUOTA_EXCEEDED: session quota reached ({}); close an idle session",
                self.cfg.max_sessions
            ));
        }
        let rt = Arc::new(Mutex::new(SessionRuntime {
            analysis: analysis.clone(),
            session_dir: self.sessions_dir().join(&analysis.session),
            database_dir: self.databases_dir().join(&analysis.session),
            worker: None,
            worker_lock: None,
            last_used: Instant::now(),
            restarts: 0,
            last_error: None,
        }));
        sessions.insert(analysis.session.clone(), rt.clone());
        Ok(rt)
    }

    fn ensure_worker(&self, rt: &mut SessionRuntime) -> Result<(), String> {
        if let Some(w) = rt.worker.as_mut() {
            if w.is_alive() && !w.tainted {
                return Ok(());
            }
            let _ = rt.retire(false, Some(false));
        }
        let _reg = AssetLock::acquire(
            &self.state_dir,
            json!({"operation": "start_worker", "session": rt.analysis.session}),
            "registry.lock",
            "project registry",
        )
        .map_err(|e| e.to_string())?;
        let wlock = AssetLock::acquire(
            &rt.database_dir,
            json!({"session": rt.analysis.session, "agent": "ida-cli-daemon"}),
            "worker.lock",
            "session IDB",
        )
        .map_err(|e| e.to_string())?;
        drop(_reg);
        rt.worker_lock = Some(wlock);

        if !rt.analysis.external_database {
            let job = read_job(&rt.session_dir);
            let expected_fp: Option<Fingerprint> = job
                .as_ref()
                .and_then(|j| j.get("database_fingerprint"))
                .and_then(|v| serde_json::from_value(v.clone()).ok());
            verify_database_fingerprint(&rt.analysis.database, expected_fp.as_ref()).map_err(|e| {
                let _ = rt.retire(false, Some(false));
                e
            })?;
            quarantine_sidecars(&rt.analysis.database).map_err(|e| {
                let _ = rt.retire(false, Some(false));
                e
            })?;
            prune_recovery(&rt.analysis.database, false);
        }

        // Serialize cold idalib initialization across processes.
        let _startup_guard = self.acquire_startup_guard(&rt.analysis.session).map_err(|e| {
            let _ = rt.retire(false, Some(false));
            e
        })?;
        let mut worker = WorkerProcess::spawn(
            &self.cfg,
            &rt.analysis.session,
            &rt.session_dir,
            &rt.database_dir,
        )
        .map_err(|e| {
            let _ = rt.retire(false, Some(false));
            e
        })?;

        // Single merged RPC: open + init Hex-Rays + verify path + PE integrity probe.
        let open_res = worker
            .call(
                "open_file",
                json!({
                    "path": display_path(&rt.analysis.source),
                    "database_path": if rt.analysis.external_database {
                        Value::Null
                    } else {
                        json!(display_path(&rt.analysis.database))
                    },
                }),
                self.cfg.startup_timeout_secs,
            )
            .map_err(|e| {
                worker.force_kill();
                let _ = rt.retire(false, Some(false));
                e
            })?;

        let expected_db = if rt.analysis.external_database {
            &rt.analysis.source
        } else {
            &rt.analysis.database
        };
        let opened_db = open_res
            .get("database_path")
            .or_else(|| open_res.get("opened"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if opened_db.is_empty() || canonical_path(Path::new(opened_db)) != canonical_path(expected_db)
        {
            worker.force_kill();
            let _ = rt.retire(false, Some(false));
            return Err("DATABASE_INTEGRITY_FAILED: worker opened unexpected IDB path".into());
        }
        let integrity = open_res.get("integrity");
        if integrity.and_then(|v| v.get("ok")).and_then(|v| v.as_bool()) != Some(true) {
            worker.force_kill();
            let _ = rt.retire(false, Some(false));
            return Err(format!("DATABASE_INTEGRITY_FAILED: {integrity:?}"));
        }

        rt.worker = Some(worker);
        rt.last_used = Instant::now();
        self.append_event(&rt.session_dir, &rt.analysis.session, "worker_started");
        Ok(())
    }

    fn acquire_startup_guard(&self, session: &str) -> Result<AssetLock, String> {
        let deadline = Instant::now() + Duration::from_secs(self.cfg.startup_timeout_secs);
        loop {
            match AssetLock::acquire(
                &self.state_dir,
                json!({"operation": "initialize_idalib", "session": session}),
                "worker-startup.lock",
                "idalib initialization",
            ) {
                Ok(l) => return Ok(l),
                Err(LockError::Busy(_)) => {
                    if Instant::now() >= deadline {
                        return Err("timed out waiting for another idalib initialization".into());
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                Err(LockError::Io(e)) => return Err(format!("startup lock error: {e}")),
            }
        }
    }

    pub fn job_snapshot(&self, analysis: &Analysis) -> Value {
        if analysis.external_database {
            return json!({
                "phase": "ready",
                "database_ready": analysis.database.is_file(),
                "legacy_ready": true,
                "completeness": "external_unknown",
                "job": Value::Null,
            });
        }
        let sdir = self.sessions_dir().join(&analysis.session);
        let Some(job) = read_job(&sdir) else {
            let ready = analysis.database.is_file();
            return json!({
                "phase": if ready { "ready" } else { "registered" },
                "database_ready": ready,
                "legacy_ready": ready,
                "completeness": if ready { json!("legacy_unknown") } else { Value::Null },
                "job": Value::Null,
            });
        };
        let mut phase = job
            .get("phase")
            .and_then(|v| v.as_str())
            .unwrap_or("failed")
            .to_string();
        let fp_matches = job
            .get("fingerprint")
            .and_then(|v| serde_json::from_value::<Fingerprint>(v.clone()).ok())
            .map(|jfp| same_content(&jfp, &analysis.fingerprint))
            .unwrap_or(false);
        let lifecycle = AssetLock::inspect(&sdir, "analysis-job.lock");
        let owns_lifecycle = lifecycle.locked
            && lifecycle
                .owner
                .as_ref()
                .map(|o| {
                    o.get("kind").and_then(|v| v.as_str()) == Some("analysis_job")
                        && o.get("job_id") == job.get("job_id")
                })
                .unwrap_or(false);

        if phase == "publishing" && !owns_lifecycle {
            let staging = job
                .get("staging")
                .and_then(|v| v.as_str())
                .map(PathBuf::from);
            if analysis.database.is_file()
                && !staging.is_some_and(|p| p.is_file())
                && fp_matches
            {
                phase = "ready".into();
            }
        }
        if ACTIVE_PHASES.contains(&phase.as_str()) && !owns_lifecycle {
            let updated = job
                .get("updated_at")
                .or_else(|| job.get("created_at"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let age = now_unix() - updated;
            if !(phase == "launching" && age < 5.0) {
                phase = "interrupted".into();
            }
        }
        let ready = phase == "ready" && analysis.database.is_file() && fp_matches;
        if phase == "ready" && !ready {
            phase = "failed".into();
        }
        let job_pid = job.get("job_pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let mut job_out = job.clone();
        if let Some(obj) = job_out.as_object_mut() {
            obj.insert("phase".into(), json!(phase));
        }
        json!({
            "phase": phase,
            "database_ready": ready,
            "legacy_ready": false,
            "completeness": if ready { "complete" } else { "pending_complete" },
            "job_active": owns_lifecycle,
            "job_process_alive": process_alive(job_pid),
            "job": job_out,
        })
    }

    fn require_ready(&self, analysis: &Analysis) -> Result<(), String> {
        let snap = self.job_snapshot(analysis);
        if snap.get("database_ready").and_then(|v| v.as_bool()) == Some(true) {
            return Ok(());
        }
        let phase = snap.get("phase").and_then(|v| v.as_str()).unwrap_or("unknown");
        let job_id = snap
            .get("job")
            .and_then(|j| j.get("job_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        let err = snap
            .get("job")
            .and_then(|j| j.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        if matches!(phase, "failed" | "interrupted" | "aborted") {
            let code = if phase == "aborted" {
                "ANALYSIS_ABORTED"
            } else {
                "ANALYSIS_FAILED"
            };
            Err(format!(
                "{code}: session {:?} is {phase} (job_id={job_id}, error={err}); run `ida-cli open` to retry",
                analysis.session
            ))
        } else {
            Err(format!(
                "ANALYSIS_PENDING: session {:?} is {phase} (job_id={job_id}); run `ida-cli status` or `ida-cli wait`",
                analysis.session
            ))
        }
    }

    fn start_analysis_job(&self, analysis: &Analysis, force: bool) -> Result<Value, String> {
        let sdir = self.sessions_dir().join(&analysis.session);
        let dbdir = self.databases_dir().join(&analysis.session);
        let _guard = AssetLock::acquire(
            &sdir,
            json!({"operation": "submit_analysis", "session": analysis.session}),
            "job-launch.lock",
            "analysis job launch",
        )
        .map_err(|e| e.to_string())?;

        let snap = self.job_snapshot(analysis);
        if !force && snap.get("database_ready").and_then(|v| v.as_bool()) == Some(true) {
            let mut out = snap;
            out["submitted"] = json!(false);
            out["reused"] = json!(true);
            return Ok(out);
        }
        let phase = snap.get("phase").and_then(|v| v.as_str()).unwrap_or("");
        if ACTIVE_PHASES.contains(&phase) {
            let mut out = snap;
            out["submitted"] = json!(false);
            out["reused"] = json!(true);
            return Ok(out);
        }

        let prev_gen = snap
            .get("job")
            .and_then(|j| j.get("generation"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let generation = prev_gen + 1;
        let job_id = random_hex(16);
        let stem = analysis
            .database
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&analysis.session);
        let ext = analysis
            .database
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("i64");
        let staging = analysis
            .database
            .with_file_name(format!("{stem}.{job_id}.staging.{ext}"));
        let now = now_unix();
        let initial = json!({
            "version": 2,
            "job_id": job_id,
            "generation": generation,
            "session": analysis.session,
            "source": display_path(&analysis.source),
            "database": display_path(&analysis.database),
            "staging": display_path(&staging),
            "fingerprint": analysis.fingerprint,
            "complete_analysis": true,
            "phase": "launching",
            "launcher_pid": std::process::id(),
            "job_pid": Value::Null,
            "worker_pid": Value::Null,
            "windows_job_name": Value::Null,
            "created_at": now,
            "updated_at": now,
            "started_at": Value::Null,
            "finished_at": Value::Null,
            "error": Value::Null,
        });
        write_job(&sdir, initial)?;
        let _ = fs::remove_file(abort_marker_path(&sdir, &job_id));

        let self_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let flags = persistent_creation_flags()?;
        let fp_json = serde_json::to_string(&analysis.fingerprint).unwrap_or_default();

        let gen_str = generation.to_string();
        let src_str = display_path(&analysis.source);
        let db_str = display_path(&analysis.database);
        let stg_str = display_path(&staging);
        let sdir_str = display_path(&sdir);
        let dbdir_str = display_path(&dbdir);
        let state_str = display_path(&self.state_dir);
        let ida_str = display_path(&self.cfg.ida_dir);
        let batch_str = display_path(&self.cfg.batch_script());
        let mw_str = self.cfg.max_workers.to_string();
        let timeout_str = self.cfg.analysis_timeout_secs.to_string();
        let job_args = [
            "_job",
            "--job-id",
            &job_id,
            "--generation",
            &gen_str,
            "--session-id",
            &analysis.session,
            "--source",
            &src_str,
            "--database",
            &db_str,
            "--staging",
            &stg_str,
            "--session-dir",
            &sdir_str,
            "--database-dir",
            &dbdir_str,
            "--state-dir",
            &state_str,
            "--ida-dir",
            &ida_str,
            "--batch-script",
            &batch_str,
            "--fingerprint-json",
            &fp_json,
            "--max-workers",
            &mw_str,
            "--analysis-timeout",
            &timeout_str,
        ];
        let job_pid = spawn_detached_no_inherit(&self_exe, &job_args, Some(&sdir), flags)
            .map_err(|e| format!("PERSISTENCE_START_FAILED: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(cur) = read_job(&sdir) {
                let p = cur.get("phase").and_then(|v| v.as_str()).unwrap_or("");
                let lc = AssetLock::inspect(&sdir, "analysis-job.lock");
                let locked_by_job = lc.locked
                    && lc
                        .owner
                        .as_ref()
                        .and_then(|o| o.get("job_id"))
                        .and_then(|v| v.as_str())
                        == Some(job_id.as_str());
                if cur.get("job_id").and_then(|v| v.as_str()) == Some(job_id.as_str())
                    && (TERMINAL_PHASES.contains(&p)
                        || matches!(p, "queued" | "analyzing" | "publishing")
                        || locked_by_job)
                {
                    let mut out = self.job_snapshot(analysis);
                    out["submitted"] = json!(true);
                    out["reused"] = json!(false);
                    return Ok(out);
                }
            }
            if !process_alive(job_pid) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        Err("PERSISTENCE_START_FAILED: detached analysis job handshake failed".into())
    }

    fn abort_analysis_job(&self, analysis: &Analysis, expected_job_id: &str) -> Result<Value, String> {
        let sdir = self.sessions_dir().join(&analysis.session);
        let _guard = AssetLock::acquire(
            &sdir,
            json!({"operation": "abort_analysis", "session": analysis.session}),
            "job-launch.lock",
            "analysis job launch",
        )
        .map_err(|e| e.to_string())?;
        let current = read_job(&sdir).unwrap_or(json!({}));
        let actual = current
            .get("job_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if actual != expected_job_id {
            return Ok(json!({
                "session": analysis.session,
                "aborted": false,
                "reason": "job_id_mismatch",
            }));
        }
        let marker = abort_marker_path(&sdir, &actual);
        let _ = fs::write(&marker, &actual);

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut matched = false;
        while Instant::now() < deadline {
            let lc = AssetLock::inspect(&sdir, "analysis-job.lock");
            matched = lc.locked
                && lc
                    .owner
                    .as_ref()
                    .and_then(|o| o.get("job_id"))
                    .and_then(|v| v.as_str())
                    == Some(actual.as_str());
            if matched || !lc.locked {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        if matched {
            let jname = current
                .get("windows_job_name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !terminate_named_job(jname, 20) {
                return Err("failed to terminate Windows Job Object for analysis job".into());
            }
        }
        while Instant::now() < deadline {
            if !AssetLock::inspect(&sdir, "analysis-job.lock").locked {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let mut final_job = read_job(&sdir).unwrap_or(current);
        if let Some(st) = final_job.get("staging").and_then(|v| v.as_str()) {
            if st.contains(&actual) {
                remove_database_family(Path::new(st));
            }
        }
        if final_job.get("phase").and_then(|v| v.as_str()) == Some("ready")
            && analysis.database.is_file()
        {
            return Ok(json!({
                "session": analysis.session,
                "aborted": false,
                "reason": "analysis completed before abort won",
            }));
        }
        final_job["phase"] = json!("aborted");
        final_job["error"] = json!("explicitly aborted");
        final_job["finished_at"] = json!(now_unix());
        final_job["updated_at"] = json!(now_unix());
        let _ = write_job(&sdir, final_job);
        let _ = fs::remove_file(&marker);
        Ok(json!({
            "session": analysis.session,
            "aborted": true,
            "job_id": actual,
        }))
    }

    fn status_row(&self, analysis: &Analysis) -> Value {
        let mut local_running = false;
        let mut local_pid: Option<u32> = None;
        let mut local_owned = false;
        let mut restarts = 0u32;
        let mut last_error: Option<String> = None;
        if let Some(rt) = self.sessions.lock().unwrap().get(&analysis.session).cloned() {
            if let Ok(mut g) = rt.try_lock() {
                local_owned = g.worker_lock.is_some();
                if let Some(w) = g.worker.as_mut() {
                    local_running = w.is_alive();
                    local_pid = Some(w.pid);
                }
                restarts = g.restarts;
                last_error = g.last_error.clone();
            } else {
                local_owned = true;
                local_running = true;
            }
        }
        let lock = if local_owned {
            None
        } else {
            let insp = AssetLock::inspect(&self.databases_dir().join(&analysis.session), "worker.lock");
            if insp.locked { Some(insp.owner) } else { None }
        };
        let snap = self.job_snapshot(analysis);
        let mut phase = snap
            .get("phase")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        if snap.get("database_ready").and_then(|v| v.as_bool()) == Some(true) && lock.is_some() {
            phase = "cross_process".into();
        }
        let mut row = analysis.to_json_row();
        if let Some(obj) = row.as_object_mut() {
            obj.insert("phase".into(), json!(phase));
            obj.insert("database_ready".into(), snap["database_ready"].clone());
            obj.insert("completeness".into(), snap["completeness"].clone());
            obj.insert("worker_running".into(), json!(local_running));
            obj.insert("worker_pid".into(), json!(local_pid));
            obj.insert("restarts".into(), json!(restarts));
            obj.insert("last_error".into(), json!(last_error));
        }
        row
    }

    pub fn reap(&self) -> usize {
        let idle_limit = Duration::from_secs(self.cfg.worker_idle_secs);
        let names: Vec<String> = self.sessions.lock().unwrap().keys().cloned().collect();
        let mut active_workers = 0usize;
        for name in names {
            let Some(rt) = self.sessions.lock().unwrap().get(&name).cloned() else {
                continue;
            };
            let Ok(mut g) = rt.try_lock() else {
                active_workers += 1;
                continue;
            };
            let has_worker = g.worker.as_mut().map(|w| w.is_alive()).unwrap_or(false);
            if has_worker && g.last_used.elapsed() >= idle_limit {
                let _ = g.retire(true, None);
                self.append_event(&g.session_dir, &name, "worker_reaped");
            } else if has_worker {
                active_workers += 1;
            }
        }
        let mut next = self.next_cleanup.lock().unwrap();
        if Instant::now() >= *next {
            let analyses: Vec<Analysis> = self.analyses.lock().unwrap().values().cloned().collect();
            for a in analyses {
                if !a.external_database {
                    prune_inactive_recovery(&a.database, &self.state_dir);
                }
            }
            *next = Instant::now() + Duration::from_secs(CHECK_INTERVAL_SECONDS);
        }
        active_workers
    }

    pub fn shutdown_all(&self) {
        let all: Vec<Arc<Mutex<SessionRuntime>>> =
            self.sessions.lock().unwrap().drain().map(|(_, v)| v).collect();
        for rt in all {
            let _ = rt.lock().unwrap().retire(true, None);
        }
    }

    fn append_event(&self, session_dir: &Path, session: &str, event: &str) {
        let _ = fs::create_dir_all(session_dir);
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(session_dir.join("events.jsonl"))
        {
            let _ = writeln!(
                f,
                "{}",
                json!({"time": now_unix(), "event": event, "session": session})
            );
        }
    }
}

fn choose_session_name(
    requested: Option<&str>,
    source: &Path,
    existing: &HashMap<String, Analysis>,
) -> Result<String, String> {
    if let Some(req) = requested {
        validate_session_name(req)?;
        if let Some(prev) = existing.get(req) {
            return Err(format!(
                "SESSION_CONFLICT: {req:?} already refers to {}",
                prev.source.display()
            ));
        }
        return Ok(req.to_string());
    }
    let stem = source
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("analysis")
        .to_ascii_lowercase();
    let mut base = String::new();
    let mut prev_dash = false;
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-') {
            base.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            base.push('-');
            prev_dash = true;
        }
    }
    let base = base.trim_matches(|c| matches!(c, '-' | '.' | '_'));
    let base = if base.is_empty() { "analysis" } else { base };
    let base = &base[..base.len().min(64)];
    if !existing.contains_key(base) {
        return Ok(base.to_string());
    }
    for suffix in 2usize.. {
        let tail = format!("-{suffix}");
        let cut = 64usize.saturating_sub(tail.len()).min(base.len());
        let cand = format!("{}{tail}", &base[..cut]);
        if !existing.contains_key(&cand) {
            return Ok(cand);
        }
    }
    unreachable!()
}
