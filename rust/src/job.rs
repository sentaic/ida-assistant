//! Detached persistent IDA analysis job runner (`ida-cli _job ...`).
//! Runs in native Rust (~2 MB RAM) while supervising `idat.exe` under a named
//! Windows Job Object (`KILL_ON_JOB_CLOSE`), slot locks, and atomic IDB publish.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::fingerprint::{display_path, quick_fingerprint, same_content, Fingerprint};
use crate::state::{abort_marker_path, now_unix, remove_database_family, write_job};
use crate::win::{
    atomic_replace, kill_process_tree, AssetLock, LockError, NamedWindowsJob, NO_WINDOW_FLAGS,
};

pub struct JobArgs {
    pub job_id: String,
    pub generation: u64,
    pub session_id: String,
    pub source: PathBuf,
    pub database: PathBuf,
    pub staging: PathBuf,
    pub session_dir: PathBuf,
    pub database_dir: PathBuf,
    pub state_dir: PathBuf,
    pub ida_dir: PathBuf,
    pub batch_script: PathBuf,
    pub fingerprint: Fingerprint,
    pub max_workers: usize,
    pub analysis_timeout: f64,
}

fn parse_job_args(args: &[String]) -> Result<JobArgs, String> {
    let mut map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let k = &args[i];
        if k.starts_with("--") {
            let v = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {k}"))?;
            map.insert(k.clone(), v.clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    let req = |k: &str| -> Result<String, String> {
        map.get(k)
            .cloned()
            .ok_or_else(|| format!("missing required job arg {k}"))
    };
    let fp: Fingerprint = serde_json::from_str(&req("--fingerprint-json")?)
        .map_err(|e| format!("invalid --fingerprint-json: {e}"))?;
    Ok(JobArgs {
        job_id: req("--job-id")?,
        generation: req("--generation")?.parse().map_err(|_| "invalid --generation")?,
        session_id: req("--session-id")?,
        source: PathBuf::from(req("--source")?),
        database: PathBuf::from(req("--database")?),
        staging: PathBuf::from(req("--staging")?),
        session_dir: PathBuf::from(req("--session-dir")?),
        database_dir: PathBuf::from(req("--database-dir")?),
        state_dir: PathBuf::from(req("--state-dir")?),
        ida_dir: PathBuf::from(req("--ida-dir")?),
        batch_script: PathBuf::from(req("--batch-script")?),
        fingerprint: fp,
        max_workers: req("--max-workers")?.parse().unwrap_or(3).max(1),
        analysis_timeout: req("--analysis-timeout")?.parse().unwrap_or(0.0),
    })
}

fn acquire_slot(
    state_dir: &Path,
    count: usize,
    owner: &Value,
    marker: &Path,
) -> Result<AssetLock, String> {
    let slots = state_dir.join("analysis-slots");
    loop {
        if marker.exists() {
            return Err("ABORTED: analysis was aborted while queued".into());
        }
        for idx in 0..count {
            match AssetLock::acquire(
                &slots,
                owner.clone(),
                &format!("slot-{idx}.lock"),
                "analysis slot",
            ) {
                Ok(lock) => return Ok(lock),
                Err(LockError::Busy(_)) => continue,
                Err(LockError::Io(e)) => return Err(format!("slot lock io error: {e}")),
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}

pub fn run_job_cli(args: &[String]) -> i32 {
    let cfg = match parse_job_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ida-cli _job error: {e}");
            return 2;
        }
    };
    run_job(cfg)
}

fn run_job(cfg: JobArgs) -> i32 {
    let marker = abort_marker_path(&cfg.session_dir, &cfg.job_id);
    let job_name = format!(r"Local\IDA-Assistant-{}", cfg.job_id);
    let now = now_unix();
    let mut state = json!({
        "version": 2,
        "job_id": cfg.job_id,
        "generation": cfg.generation,
        "session": cfg.session_id,
        "source": display_path(&cfg.source),
        "database": display_path(&cfg.database),
        "staging": display_path(&cfg.staging),
        "fingerprint": cfg.fingerprint,
        "complete_analysis": true,
        "phase": "launching",
        "launcher_pid": Value::Null,
        "job_pid": std::process::id(),
        "worker_pid": Value::Null,
        "windows_job_name": job_name,
        "created_at": now,
        "updated_at": now,
        "started_at": now,
        "finished_at": Value::Null,
        "error": Value::Null,
    });

    let _windows_job = match NamedWindowsJob::create_and_assign(&job_name) {
        Ok(j) => j,
        Err(e) => {
            mark_terminal(&cfg.session_dir, &mut state, "failed", Some(&e));
            return 1;
        }
    };

    let owner = json!({
        "kind": "analysis_job",
        "job_id": cfg.job_id,
        "session": cfg.session_id,
    });

    let _lifecycle = match AssetLock::acquire(
        &cfg.session_dir,
        owner.clone(),
        "analysis-job.lock",
        "analysis job",
    ) {
        Ok(l) => l,
        Err(e) => {
            mark_terminal(&cfg.session_dir, &mut state, "failed", Some(&e.to_string()));
            return 1;
        }
    };

    state["phase"] = json!("queued");
    state["updated_at"] = json!(now_unix());
    let _ = write_job(&cfg.session_dir, state.clone());

    let _slot = match acquire_slot(&cfg.state_dir, cfg.max_workers, &owner, &marker) {
        Ok(s) => s,
        Err(e) => {
            let aborted = e.starts_with("ABORTED:");
            mark_terminal(
                &cfg.session_dir,
                &mut state,
                if aborted { "aborted" } else { "failed" },
                Some(&e),
            );
            let _ = fs::remove_file(&marker);
            return if aborted { 20 } else { 1 };
        }
    };

    let mut worker_lock = match AssetLock::acquire(
        &cfg.database_dir,
        owner.clone(),
        "worker.lock",
        "session IDB",
    ) {
        Ok(l) => l,
        Err(e) => {
            mark_terminal(&cfg.session_dir, &mut state, "failed", Some(&e.to_string()));
            let _ = fs::remove_file(&marker);
            return 1;
        }
    };

    let outcome = execute_idat(&cfg, &marker, &mut state);
    match outcome {
        Ok(()) => {
            worker_lock.release();
            remove_database_family(&cfg.staging);
            let _ = fs::remove_file(&marker);
            0
        }
        Err((aborted, msg)) => {
            remove_database_family(&cfg.staging);
            mark_terminal(
                &cfg.session_dir,
                &mut state,
                if aborted { "aborted" } else { "failed" },
                Some(&msg),
            );
            let _ = fs::remove_file(&marker);
            if aborted { 20 } else { 1 }
        }
    }
}

fn execute_idat(cfg: &JobArgs, marker: &Path, state: &mut Value) -> Result<(), (bool, String)> {
    if marker.exists() {
        return Err((true, "analysis was aborted before startup".into()));
    }
    let current_fp = quick_fingerprint(&cfg.source).map_err(|e| (false, e))?;
    if !same_content(&current_fp, &cfg.fingerprint) {
        return Err((
            false,
            "SOURCE_CHANGED_DURING_ANALYSIS: refusing to publish a stale IDB".into(),
        ));
    }
    remove_database_family(&cfg.staging);
    if let Some(parent) = cfg.staging.parent() {
        fs::create_dir_all(parent).map_err(|e| (false, format!("mkdir staging: {e}")))?;
    }
    let ida_user_dir = cfg.session_dir.join("ida-user");
    fs::create_dir_all(&ida_user_dir).map_err(|e| (false, format!("mkdir ida-user: {e}")))?;

    let idat_exe = cfg.ida_dir.join("idat.exe");
    if !idat_exe.is_file() {
        return Err((false, format!("idat.exe not found at {}", idat_exe.display())));
    }

    let bootstrap_log = cfg.session_dir.join("bootstrap.log");
    let started = now_unix();
    let mut log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&bootstrap_log)
        .map_err(|e| (false, format!("open bootstrap.log: {e}")))?;
    let _ = writeln!(
        log_file,
        "{}",
        json!({
            "time": started,
            "event": "idat_starting",
            "runner_pid": std::process::id(),
            "source": display_path(&cfg.source),
            "database": display_path(&cfg.staging),
            "wait_for_analysis": true,
        })
    );
    let _ = log_file.flush();
    let log_stderr = log_file
        .try_clone()
        .map_err(|e| (false, format!("clone bootstrap.log: {e}")))?;

    let mut child = Command::new(&idat_exe)
        .args([
            "-A",
            "-c",
            &format!("-o{}", display_path(&cfg.staging)),
            &format!("-S{}", display_path(&cfg.batch_script)),
            &display_path(&cfg.source),
        ])
        .current_dir(&cfg.session_dir)
        .env("IDAUSR", display_path(&ida_user_dir))
        .env("IDADIR", display_path(&cfg.ida_dir))
        .env("IDA_ASSISTANT_BATCH_WAIT", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_stderr))
        .creation_flags(NO_WINDOW_FLAGS)
        .spawn()
        .map_err(|e| (false, format!("failed to spawn idat.exe: {e}")))?;

    let child_pid = child.id();
    state["phase"] = json!("analyzing");
    state["worker_pid"] = json!(child_pid);
    state["updated_at"] = json!(now_unix());
    let _ = write_job(&cfg.session_dir, state.clone());

    let deadline = if cfg.analysis_timeout > 0.0 {
        Some(Instant::now() + Duration::from_secs_f64(cfg.analysis_timeout))
    } else {
        None
    };

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {}
            Err(e) => return Err((false, format!("wait idat failed: {e}"))),
        }
        if marker.exists() {
            kill_process_tree(child_pid);
            let _ = child.wait();
            return Err((true, "analysis was aborted".into()));
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                kill_process_tree(child_pid);
                let _ = child.wait();
                return Err((false, format!("analysis exceeded {}s", cfg.analysis_timeout)));
            }
        }
        thread::sleep(Duration::from_millis(150));
    };

    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&bootstrap_log) {
        let _ = writeln!(
            f,
            "{}",
            json!({
                "time": now_unix(),
                "event": "idat_exited",
                "returncode": status.code(),
                "elapsed_seconds": ((now_unix() - started) * 1000.0).round() / 1000.0,
                "database_exists": cfg.staging.is_file(),
                "database_size": fs::metadata(&cfg.staging).ok().map(|m| m.len()),
            })
        );
    }

    if !status.success() || !cfg.staging.is_file() {
        return Err((
            false,
            format!(
                "IDA database creation failed (rc={:?}); see {}",
                status.code(),
                bootstrap_log.display()
            ),
        ));
    }
    if marker.exists() {
        return Err((true, "analysis was aborted before publication".into()));
    }
    let post_fp = quick_fingerprint(&cfg.source).map_err(|e| (false, e))?;
    if !same_content(&post_fp, &cfg.fingerprint) {
        return Err((
            false,
            "SOURCE_CHANGED_DURING_ANALYSIS: refusing to publish a stale IDB".into(),
        ));
    }

    state["phase"] = json!("publishing");
    state["updated_at"] = json!(now_unix());
    let _ = write_job(&cfg.session_dir, state.clone());

    if let Some(parent) = cfg.database.parent() {
        fs::create_dir_all(parent).map_err(|e| (false, format!("mkdir db parent: {e}")))?;
    }
    atomic_replace(&cfg.staging, &cfg.database)
        .map_err(|e| (false, format!("atomic publish replace failed: {e}")))?;

    let db_fp = quick_fingerprint(&cfg.database).map_err(|e| (false, e))?;
    let db_size = fs::metadata(&cfg.database).map(|m| m.len()).unwrap_or(0);
    let done_at = now_unix();
    state["phase"] = json!("ready");
    state["database_size"] = json!(db_size);
    state["database_fingerprint"] = serde_json::to_value(&db_fp).unwrap_or(Value::Null);
    state["finished_at"] = json!(done_at);
    state["updated_at"] = json!(done_at);
    write_job(&cfg.session_dir, state.clone()).map_err(|e| (false, e))?;
    Ok(())
}

fn mark_terminal(session_dir: &Path, state: &mut Value, phase: &str, err: Option<&str>) {
    let ts = now_unix();
    state["phase"] = json!(phase);
    state["error"] = match err {
        Some(e) => json!(e),
        None => Value::Null,
    };
    state["finished_at"] = json!(ts);
    state["updated_at"] = json!(ts);
    let _ = write_job(session_dir, state.clone());
}
