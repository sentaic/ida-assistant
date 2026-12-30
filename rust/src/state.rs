//! Project `.ida/` disk state: manifests, job files, path normalization, sidecar quarantine,
//! and bounded 24-hour recovery retention.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::fingerprint::{canonical_path, display_path, Fingerprint};
use crate::win::{atomic_write_json, is_reparse_point, random_hex, AssetLock, LockError};

pub const SIDECAR_SUFFIXES: [&str; 5] = ["id0", "id1", "id2", "nam", "til"];
pub const RETENTION_SECONDS: f64 = 24.0 * 60.0 * 60.0;
pub const CHECK_INTERVAL_SECONDS: u64 = 3 * 60 * 60;

pub fn now_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn is_wsl_linux_filesystem(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    norm.starts_with(r"\\wsl.localhost\") || norm.starts_with(r"\\wsl$\")
}

/// Convert `/mnt/<drive>/...` WSL paths to `<DRIVE>:\...` cleanly on Windows.
pub fn normalize_wsl_or_win_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("/mnt/") {
        let mut chars = rest.chars();
        if let Some(drive) = chars.next() {
            if drive.is_ascii_alphabetic() {
                let after = chars.as_str();
                if after.is_empty() || after.starts_with('/') {
                    let win_rest = after.replace('/', "\\");
                    return PathBuf::from(format!(
                        "{}:{}",
                        drive.to_ascii_uppercase(),
                        if win_rest.is_empty() { "\\" } else { &win_rest }
                    ));
                }
            }
        }
    }
    PathBuf::from(trimmed)
}

/// Resolve project root: explicit flag -> IDA_PROJECT_ROOT -> walk up looking for `.ida` -> cwd.
pub fn resolve_project_root(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(val) = explicit {
        let p = normalize_wsl_or_win_path(val);
        return Ok(fs::canonicalize(&p).unwrap_or(p));
    }
    if let Ok(env_val) = std::env::var("IDA_PROJECT_ROOT") {
        if !env_val.trim().is_empty() {
            let p = normalize_wsl_or_win_path(&env_val);
            return Ok(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    let cwd = std::env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?;
    let mut probe = Some(cwd.as_path());
    while let Some(dir) = probe {
        if dir.join(".ida").is_dir() {
            return Ok(dir.to_path_buf());
        }
        probe = dir.parent();
    }
    Ok(cwd)
}

pub fn ensure_supported_project_root(project_root: &Path) -> Result<(), String> {
    if is_wsl_linux_filesystem(project_root) {
        return Err(format!(
            "WSL_LINUX_FILESYSTEM_UNSUPPORTED: project root resolves to WSL Linux filesystem ({}). \
             Move or open the project under /mnt/c/... or /mnt/d/...",
            project_root.display()
        ));
    }
    if !project_root.is_dir() {
        return Err(format!(
            "project root is not a directory: {}",
            project_root.display()
        ));
    }
    Ok(())
}

pub fn store_state_path(path: &Path, state_dir: &Path) -> String {
    let resolved = PathBuf::from(display_path(path));
    let base = PathBuf::from(display_path(state_dir));
    if let Ok(rel) = resolved.strip_prefix(&base) {
        rel.to_string_lossy().replace('\\', "/")
    } else {
        resolved.to_string_lossy().to_string()
    }
}

pub fn load_state_path(value: &str, state_dir: &Path, legacy_dir: Option<&Path>) -> PathBuf {
    let stored = PathBuf::from(value);
    if !stored.is_absolute() {
        let joined = state_dir.join(&stored);
        return PathBuf::from(display_path(&joined));
    }
    let resolved = PathBuf::from(display_path(&stored));
    if let Some(legacy) = legacy_dir {
        if let Some(name) = stored.file_name() {
            let relocated = PathBuf::from(display_path(&legacy.join(name)));
            if relocated.is_file() || !resolved.exists() {
                return relocated;
            }
        }
    }
    resolved
}

pub fn validate_session_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("session must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}".into());
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err("session must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}".into());
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
        return Err("session must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}".into());
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Analysis {
    pub session: String,
    pub source: PathBuf,
    pub fingerprint: Fingerprint,
    pub database: PathBuf,
    pub external_database: bool,
    pub created_at: f64,
    pub updated_at: f64,
    pub renamed_from: Vec<String>,
}

impl Analysis {
    pub fn source_key(&self) -> String {
        canonical_path(&self.source)
    }

    pub fn to_json_row(&self) -> Value {
        json!({
            "session": self.session,
            "source": display_path(&self.source),
            "database": display_path(&self.database),
            "external_database": self.external_database,
            "fingerprint": self.fingerprint,
            "renamed_from": self.renamed_from,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct StoredManifest {
    version: Option<u32>,
    session: String,
    source: String,
    fingerprint: Fingerprint,
    database: String,
    external_database: bool,
    created_at: Option<f64>,
    updated_at: Option<f64>,
    #[serde(default)]
    renamed_from: Vec<String>,
}

pub fn write_manifest(state_dir: &Path, analysis: &Analysis) -> Result<(), String> {
    let path = state_dir
        .join("databases")
        .join(&analysis.session)
        .join("database.json");
    let stored = StoredManifest {
        version: Some(2),
        session: analysis.session.clone(),
        source: display_path(&analysis.source),
        fingerprint: analysis.fingerprint.clone(),
        database: if analysis.external_database {
            display_path(&analysis.database)
        } else {
            store_state_path(&analysis.database, state_dir)
        },
        external_database: analysis.external_database,
        created_at: Some(analysis.created_at),
        updated_at: Some(analysis.updated_at),
        renamed_from: analysis.renamed_from.clone(),
    };
    atomic_write_json(&path, &stored).map_err(|e| format!("write manifest failed: {e}"))
}

pub fn load_analyses(state_dir: &Path) -> HashMap<String, Analysis> {
    let mut out = HashMap::new();
    let db_root = state_dir.join("databases");
    let Ok(entries) = fs::read_dir(&db_root) else {
        return out;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let manifest_path = dir.join("database.json");
        let Ok(raw) = fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(row) = serde_json::from_str::<StoredManifest>(&raw) else {
            continue;
        };
        if validate_session_name(&row.session).is_err() {
            continue;
        }
        let database = if row.external_database {
            PathBuf::from(display_path(Path::new(&row.database)))
        } else {
            load_state_path(&row.database, state_dir, Some(&dir))
        };
        let now = now_unix();
        out.insert(
            row.session.clone(),
            Analysis {
                session: row.session,
                source: PathBuf::from(display_path(Path::new(&row.source))),
                fingerprint: row.fingerprint,
                database,
                external_database: row.external_database,
                created_at: row.created_at.unwrap_or(now),
                updated_at: row.updated_at.unwrap_or(now),
                renamed_from: row.renamed_from,
            },
        );
    }
    out
}

pub fn read_job(session_dir: &Path) -> Option<Value> {
    let raw = fs::read_to_string(session_dir.join("analysis-job.json")).ok()?;
    let mut val: Value = serde_json::from_str(&raw).ok()?;
    let obj = val.as_object_mut()?;
    let state_dir = session_dir.parent()?.parent()?;
    let sname = session_dir.file_name()?.to_string_lossy().to_string();
    let legacy_dir = state_dir.join("databases").join(&sname);
    for key in ["database", "staging"] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()).map(|s| s.to_string()) {
            let resolved = load_state_path(&s, state_dir, Some(&legacy_dir));
            obj.insert(key.into(), Value::String(display_path(&resolved)));
        }
    }
    Some(val)
}

pub fn write_job(session_dir: &Path, mut value: Value) -> Result<(), String> {
    fs::create_dir_all(session_dir).map_err(|e| format!("create session dir failed: {e}"))?;
    let state_dir = session_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(|| "invalid session_dir".to_string())?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("version".into(), Value::from(2));
        for key in ["database", "staging"] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str()).map(|s| s.to_string()) {
                let stored = store_state_path(Path::new(&s), state_dir);
                obj.insert(key.into(), Value::String(stored));
            }
        }
    }
    atomic_write_json(&session_dir.join("analysis-job.json"), &value)
        .map_err(|e| format!("write analysis-job.json failed: {e}"))
}

pub fn abort_marker_path(session_dir: &Path, job_id: &str) -> PathBuf {
    session_dir.join(format!("analysis-abort.{job_id}"))
}

pub fn remove_database_family(database: &Path) {
    let _ = fs::remove_file(database);
    for ext in SIDECAR_SUFFIXES {
        let _ = fs::remove_file(database.with_extension(ext));
    }
}

pub fn quarantine_sidecars(database: &Path) -> Result<Vec<PathBuf>, String> {
    let mut leftovers = Vec::new();
    for ext in SIDECAR_SUFFIXES {
        let p = database.with_extension(ext);
        if p.exists() {
            leftovers.push(p);
        }
    }
    if leftovers.is_empty() {
        return Ok(Vec::new());
    }
    let parent = database
        .parent()
        .ok_or_else(|| "database has no parent directory".to_string())?;
    let recovery = parent.join(format!("orphan-{}", random_hex(16)));
    fs::create_dir(&recovery).map_err(|e| format!("create orphan dir failed: {e}"))?;
    let mut moved = Vec::new();
    for src in leftovers {
        if let Some(name) = src.file_name() {
            let dst = recovery.join(name);
            fs::rename(&src, &dst).map_err(|e| format!("move sidecar failed: {e}"))?;
            moved.push(dst);
        }
    }
    Ok(moved)
}

pub fn verify_database_fingerprint(database: &Path, expected: Option<&Fingerprint>) -> Result<(), String> {
    let Some(exp) = expected else {
        return Ok(());
    };
    let actual = crate::fingerprint::quick_fingerprint(database)?;
    if actual != *exp {
        return Err(
            "DATABASE_CHANGED: published IDB differs from its saved fingerprint; \
             inspect/recover it or rebuild explicitly with `open --reset`"
                .into(),
        );
    }
    Ok(())
}

fn plain_file(path: &Path) -> bool {
    !is_reparse_point(path) && path.is_file()
}

fn plain_dir(path: &Path) -> bool {
    !is_reparse_point(path) && path.is_dir()
}

fn file_mtime(path: &Path) -> f64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn prune_recovery(database: &Path, successful_save: bool) {
    let Some(parent) = database.parent() else { return };
    if !plain_dir(parent) || !plain_file(database) {
        return;
    }
    let Ok(meta) = fs::metadata(database) else { return };
    if meta.len() == 0 {
        return;
    }
    let Some(stem) = database.file_stem().and_then(|s| s.to_str()) else { return };
    let db_ext = database.extension().and_then(|s| s.to_str()).unwrap_or("i64");
    let cutoff = now_unix() - RETENTION_SECONDS;

    let mut save_groups: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut orphan_groups: Vec<(f64, Vec<PathBuf>, PathBuf)> = Vec::new();
    let prefix = format!("{stem}.save-");

    let Ok(entries) = fs::read_dir(parent) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else { continue };
        if let Some(rest) = name.strip_prefix(&prefix) {
            if let Some((hex_part, ext)) = rest.split_once('.') {
                if is_hex32(hex_part)
                    && (ext == db_ext || SIDECAR_SUFFIXES.contains(&ext))
                    && plain_file(&p)
                {
                    save_groups.entry(hex_part.to_string()).or_default().push(p);
                }
            }
        } else if let Some(hex_part) = name.strip_prefix("orphan-") {
            if is_hex32(hex_part) && plain_dir(&p) {
                let Ok(children) = fs::read_dir(&p) else { continue };
                let mut files = Vec::new();
                let mut all_allowed = true;
                for c in children.flatten() {
                    let cp = c.path();
                    let cname = cp.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    let ok = SIDECAR_SUFFIXES
                        .iter()
                        .any(|ext| cname == format!("{stem}.{ext}"))
                        && plain_file(&cp);
                    if !ok {
                        all_allowed = false;
                        break;
                    }
                    files.push(cp);
                }
                if all_allowed {
                    orphan_groups.push((file_mtime(&p), files, p));
                }
            }
        }
    }

    let mut saves: Vec<(f64, Vec<PathBuf>)> = save_groups
        .into_values()
        .map(|files| {
            let mtime = files.iter().map(|f| file_mtime(f)).fold(0.0_f64, f64::max);
            (mtime, files)
        })
        .collect();
    saves.sort_by(|a, b| b.0.total_cmp(&a.0));
    for (idx, (mtime, files)) in saves.into_iter().enumerate() {
        if !successful_save && idx == 0 && mtime > cutoff {
            continue;
        }
        for f in files {
            let _ = fs::remove_file(f);
        }
    }

    orphan_groups.sort_by(|a, b| b.0.total_cmp(&a.0));
    for (idx, (mtime, files, dir)) in orphan_groups.into_iter().enumerate() {
        if !successful_save && idx == 0 && mtime > cutoff {
            continue;
        }
        for f in files {
            let _ = fs::remove_file(f);
        }
        let _ = fs::remove_dir(dir);
    }
}

pub fn prune_inactive_recovery(database: &Path, state_dir: &Path) {
    let Some(parent) = database.parent() else { return };
    if !parent.is_dir() {
        return;
    }
    let reg = AssetLock::acquire(
        state_dir,
        json!({"operation": "recovery_cleanup"}),
        "registry.lock",
        "project registry",
    );
    let Ok(_reg_guard) = reg else { return };
    match AssetLock::acquire(
        parent,
        json!({"operation": "recovery_cleanup"}),
        "worker.lock",
        "session IDB",
    ) {
        Ok(_guard) => prune_recovery(database, false),
        Err(LockError::Busy(_)) | Err(LockError::Io(_)) => {}
    }
}
